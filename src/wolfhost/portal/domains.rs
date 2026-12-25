use actix_web::{web, HttpRequest, HttpResponse};
use crate::wolfhost::AppState;
use crate::wolfhost::models::domain::{
    check_domain_claim_conflict, customer_owns_parent_domain, domain_still_referenced_after_delete,
    normalize_and_validate_domain, normalize_domain_key, validate_document_root,
    CreateDomainRequest, Domain, DomainStatus, DomainType, UpdateDomainRequest,
};
use crate::wolfhost::models::service::ServiceBackend;
use std::sync::Arc;

async fn container_exec(container: &str, command: &str, node_id: &str) -> Result<serde_json::Value, String> {
    // Try local first, then node proxy
    let local = format!("/api/containers/lxc/{}/exec", container);
    if let Ok(r) = crate::wolfhost::api::servers::wolfstack_post_pub(&local, &serde_json::json!({"command": command})).await
        && (r["ok"].as_bool() == Some(true) || r.get("exit_code").is_some()) {
            return Ok(r);
        }
    if !node_id.is_empty() {
        let remote = format!("/api/nodes/{}/proxy/containers/lxc/{}/exec", node_id, container);
        return crate::wolfhost::api::servers::wolfstack_post_pub(&remote, &serde_json::json!({"command": command})).await;
    }
    Err("Container not reachable".to_string())
}

pub async fn list(req: HttpRequest, state: web::Data<Arc<AppState>>) -> HttpResponse {
    let customer_id = match super::auth::get_customer_id(&req, &state).await {
        Some(id) => id,
        None => return HttpResponse::Unauthorized().json(serde_json::json!({"error": "Not authenticated"})),
    };

    // Check if customer has any DA-backed services — fetch domains live from DA
    let services = state.services.list().await;
    let my_services: Vec<_> = services.iter().filter(|s| s.customer_id == customer_id).collect();

    let mut all_domains = Vec::new();

    for svc in &my_services {
        if svc.backend == ServiceBackend::DirectAdmin && !svc.da_instance_id.is_empty() {
            // Fetch live from DirectAdmin
            let instances = state.da_instances.list().await;
            if let Some(da_inst) = instances.iter().find(|i| i.id == svc.da_instance_id) {
                let pass = crate::wolfhost::provisioning::directadmin::deobfuscate_password(&da_inst.admin_password_enc);
                let da = crate::wolfhost::provisioning::directadmin::DaClient::new(&da_inst.url, &da_inst.admin_user, &pass);
                if let Ok(domains) = da.list_domains(&svc.da_username).await {
                    for name in domains {
                        all_domains.push(serde_json::json!({
                            "id": format!("da-{}-{}", svc.id, name),
                            "service_id": svc.id,
                            "customer_id": customer_id,
                            "name": name,
                            "domain_type": "primary",
                            "document_root": format!("/home/{}/domains/{}/public_html", svc.da_username, name),
                            "status": "active",
                            "created_at": svc.created_at,
                        }));
                    }
                }
            }
        } else {
            // Native — read from local store
            let domains = state.domains.list().await;
            for d in domains.into_iter().filter(|d| d.service_id == svc.id && d.customer_id == customer_id) {
                all_domains.push(serde_json::to_value(&d).unwrap_or_default());
            }
        }
    }

    HttpResponse::Ok().json(all_domains)
}

pub async fn create(req: HttpRequest, state: web::Data<Arc<AppState>>, body: web::Json<CreateDomainRequest>) -> HttpResponse {
    let customer_id = match super::auth::get_customer_id(&req, &state).await {
        Some(id) => id,
        None => return HttpResponse::Unauthorized().json(serde_json::json!({"error": "Not authenticated"})),
    };

    let r = body.into_inner();
    let domain_name = match normalize_and_validate_domain(&r.name) {
        Ok(d) => d,
        Err(e) => return HttpResponse::BadRequest().json(serde_json::json!({"error": e})),
    };
    if let Err(e) = validate_document_root(&r.document_root) {
        return HttpResponse::BadRequest().json(serde_json::json!({"error": e}));
    }

    let _claim_guard = state.domain_claim_lock.lock().await;

    let services = state.services.list().await;
    let service = match services.iter().find(|s| s.id == r.service_id && s.customer_id == customer_id) {
        Some(s) => s.clone(),
        None => return HttpResponse::Forbidden().json(serde_json::json!({"error": "Service not found"})),
    };

    let existing_domains = state.domains.list().await;
    if check_domain_claim_conflict(&domain_name, &customer_id, &services, &existing_domains, None, None).is_some() {
        return HttpResponse::Conflict().json(serde_json::json!({"error": "Domain is already claimed or conflicts with an existing domain"}));
    }

    // DirectAdmin backend — create domain via DA API
    if service.backend == ServiceBackend::DirectAdmin && !service.da_instance_id.is_empty() {
        let instances = state.da_instances.list().await;
        let da_inst = match instances.iter().find(|i| i.id == service.da_instance_id) {
            Some(i) => i,
            None => return HttpResponse::InternalServerError().json(serde_json::json!({"error": "DirectAdmin instance for this service is no longer configured"})),
        };
        let pass = crate::wolfhost::provisioning::directadmin::deobfuscate_password(&da_inst.admin_password_enc);
        let da = crate::wolfhost::provisioning::directadmin::DaClient::new(&da_inst.url, &da_inst.admin_user, &pass);

        if r.domain_type == DomainType::Subdomain {
            let da_domains = match da.list_domains(&service.da_username).await {
                Ok(ds) => ds,
                Err(e) => return HttpResponse::BadGateway().json(serde_json::json!({"error": format!("DirectAdmin list_domains failed: {}", e)})),
            };
            let owns_parent = customer_owns_parent_domain(&customer_id, &domain_name, &services, &existing_domains)
                || da_domains.iter().any(|d| {
                    let parent = normalize_domain_key(d);
                    !parent.is_empty() && domain_name.ends_with(&format!(".{}", parent))
                });
            if !owns_parent {
                return HttpResponse::Forbidden().json(serde_json::json!({"error": "Parent domain is not owned by this account"}));
            }
        }

        if let Err(e) = da.create_domain(&service.da_username, &domain_name).await {
            return HttpResponse::InternalServerError().json(serde_json::json!({"error": format!("DirectAdmin: {}", e)}));
        }

        let now = chrono::Utc::now().to_rfc3339();
        let domain = Domain {
            id: uuid::Uuid::new_v4().to_string(),
            service_id: r.service_id.clone(),
            customer_id: customer_id.clone(),
            name: domain_name.clone(),
            domain_type: r.domain_type.clone(),
            document_root: r.document_root.clone(),
            dns_records: Vec::new(),
            status: DomainStatus::Active,
            created_at: now,
        };

        let id = domain.id.clone();
        let services_snap = services.clone();
        let dom_check = domain_name.clone();
        let cust_check = customer_id.clone();
        enum ClaimError {
            Conflict,
            Store(String),
        }
        impl From<String> for ClaimError {
            fn from(s: String) -> Self { Self::Store(s) }
        }
        match state.domains.try_update_with(|items| -> Result<(), ClaimError> {
            if check_domain_claim_conflict(&dom_check, &cust_check, &services_snap, items, None, None).is_some() {
                return Err(ClaimError::Conflict);
            }
            items.push(domain);
            Ok(())
        }).await {
            Ok(()) => {}
            Err(ClaimError::Conflict) => {
                return HttpResponse::Conflict().json(serde_json::json!({"error": "Domain is already claimed or conflicts with an existing domain"}));
            }
            Err(ClaimError::Store(e)) => {
                return HttpResponse::InternalServerError().json(serde_json::json!({"error": e}));
            }
        }

        return HttpResponse::Created().json(serde_json::json!({
            "id": id,
            "message": format!("Domain {} created via DirectAdmin.", domain_name),
        }));
    }

    if r.domain_type == DomainType::Subdomain
        && !customer_owns_parent_domain(&customer_id, &domain_name, &services, &existing_domains)
    {
        return HttpResponse::Forbidden().json(serde_json::json!({"error": "Parent domain is not owned by this account"}));
    }

    let doc_root = if r.document_root.is_empty() {
        match r.domain_type {
            DomainType::Subdomain => format!("/var/www/{}", domain_name),
            _ => "/var/www/html".to_string(),
        }
    } else {
        r.document_root.clone()
    };

    let now = chrono::Utc::now().to_rfc3339();
    let domain = Domain {
        id: uuid::Uuid::new_v4().to_string(),
        service_id: r.service_id.clone(),
        customer_id: customer_id.clone(),
        name: domain_name.clone(),
        domain_type: r.domain_type.clone(),
        document_root: doc_root.clone(),
        dns_records: Vec::new(),
        status: DomainStatus::Active,
        created_at: now,
    };

    let id = domain.id.clone();
    let services_snap = services.clone();
    let dom_check = domain_name.clone();
    let cust_check = customer_id.clone();
    enum ClaimError {
        Conflict,
        Store(String),
    }
    impl From<String> for ClaimError {
        fn from(s: String) -> Self { Self::Store(s) }
    }
    match state.domains.try_update_with(|items| -> Result<(), ClaimError> {
        if check_domain_claim_conflict(&dom_check, &cust_check, &services_snap, items, None, None).is_some() {
            return Err(ClaimError::Conflict);
        }
        items.push(domain);
        Ok(())
    }).await {
        Ok(()) => {}
        Err(ClaimError::Conflict) => {
            return HttpResponse::Conflict().json(serde_json::json!({"error": "Domain is already claimed or conflicts with an existing domain"}));
        }
        Err(ClaimError::Store(e)) => {
            return HttpResponse::InternalServerError().json(serde_json::json!({"error": e}));
        }
    }

    // Provision the domain in the background
    let container = service.container_name.clone();
    let node_id = service.server_node.clone();
    let container_ip = service.container_ip.clone();
    let host_ip = service.host_ip.clone();
    let branding = state.config.get_branding();
    let ns1 = branding.ns1.clone();
    let ns2 = branding.ns2.clone();

    if !container.is_empty() {
        let dn = domain_name.clone();
        let dr = doc_root.clone();
        let dt = r.domain_type.clone();

        tokio::spawn(async move {
            log::info!("Provisioning domain {} on container {}", dn, container);

            // Create document root and Apache vhost inside the container
            let dr_q = crate::wolfhost::provisioning::native_tools::squote(&dr);
            let vhost_cmd = match dt {
                DomainType::Subdomain => format!(
                    r#"mkdir -p {dr_q} && chown www-data:www-data {dr_q} && \
                    cat > /etc/apache2/sites-available/{dn}.conf << 'EOF'
<VirtualHost *:80>
    ServerName {dn}
    DocumentRoot {dr}
    <Directory {dr}>
        Options -Indexes +FollowSymLinks
        AllowOverride All
        Require all granted
    </Directory>
</VirtualHost>
EOF
if [ -d /etc/apache2/sites-enabled ]; then
    ln -sf /etc/apache2/sites-available/{dn}.conf /etc/apache2/sites-enabled/{dn}.conf
    systemctl reload apache2 2>/dev/null
elif [ -d /etc/httpd/conf.d ]; then
    cp /etc/apache2/sites-available/{dn}.conf /etc/httpd/conf.d/{dn}.conf 2>/dev/null
    systemctl reload httpd 2>/dev/null
fi
echo DONE"#, dn = dn, dr = dr, dr_q = dr_q),
                _ => format!(
                    r#"cat > /etc/apache2/sites-available/{dn}.conf << 'EOF'
<VirtualHost *:80>
    ServerName {dn}
    ServerAlias www.{dn}
    DocumentRoot {dr}
    <Directory {dr}>
        Options -Indexes +FollowSymLinks
        AllowOverride All
        Require all granted
    </Directory>
</VirtualHost>
EOF
if [ -d /etc/apache2/sites-enabled ]; then
    ln -sf /etc/apache2/sites-available/{dn}.conf /etc/apache2/sites-enabled/{dn}.conf
    systemctl reload apache2 2>/dev/null
elif [ -d /etc/httpd/conf.d ]; then
    cp /etc/apache2/sites-available/{dn}.conf /etc/httpd/conf.d/{dn}.conf 2>/dev/null
    systemctl reload httpd 2>/dev/null
fi
echo DONE"#, dn = dn, dr = dr),
            };

            container_exec(&container, &vhost_cmd, &node_id).await.ok();

            // Create default index if document root is new
            if dr != "/var/www/html" {
                let index_cmd = format!(
                    r#"if [ ! -f {dr_q}/index.html ]; then
                        echo '<html><body><h1>{dn}</h1><p>Website ready.</p></body></html>' > {dr_q}/index.html
                        chown www-data:www-data {dr_q}/index.html
                    fi"#, dr_q = dr_q, dn = dn
                );
                container_exec(&container, &index_cmd, &node_id).await.ok();
            }

            // Create nginx reverse proxy on the host for this domain
            if !container_ip.is_empty() {
                crate::wolfhost::provisioning::container::setup_host_reverse_proxy(&dn, &container_ip).ok();
                log::info!("Reverse proxy created for {} -> {}", dn, container_ip);
            }

            // Create DNS zone if PowerDNS is running
            if !ns1.is_empty() && !host_ip.is_empty() {
                crate::wolfhost::provisioning::dns::create_zone(&dn, &host_ip, &ns1, &ns2).ok();
                log::info!("DNS zone created for {}", dn);
            }

            log::info!("Domain {} provisioned", dn);
        });
    }

    HttpResponse::Created().json(serde_json::json!({
        "id": id,
        "message": format!("Domain {} added. Apache vhost, reverse proxy, and DNS zone are being configured.", domain_name),
    }))
}

pub async fn update(req: HttpRequest, state: web::Data<Arc<AppState>>, path: web::Path<String>, body: web::Json<UpdateDomainRequest>) -> HttpResponse {
    let customer_id = match super::auth::get_customer_id(&req, &state).await {
        Some(id) => id,
        None => return HttpResponse::Unauthorized().json(serde_json::json!({"error": "Not authenticated"})),
    };

    let id = path.into_inner();
    let r = body.into_inner();
    if let Some(ref dr) = r.document_root
        && let Err(e) = validate_document_root(dr)
    {
        return HttpResponse::BadRequest().json(serde_json::json!({"error": e}));
    }

    let result = state.domains.try_update_with(|items| -> Result<bool, String> {
        if let Some(d) = items.iter_mut().find(|d| d.id == id && d.customer_id == customer_id) {
            if let Some(v) = r.document_root { d.document_root = v; }
            if let Some(v) = r.dns_records { d.dns_records = v; }
            if let Some(v) = r.status { d.status = v; }
            Ok(true)
        } else {
            Ok(false)
        }
    }).await;

    match result {
        Ok(true) => HttpResponse::Ok().json(serde_json::json!({"status": "updated"})),
        Ok(false) => HttpResponse::NotFound().json(serde_json::json!({"error": "Domain not found"})),
        Err(e) => HttpResponse::InternalServerError().json(serde_json::json!({"error": e})),
    }
}

pub async fn delete(req: HttpRequest, state: web::Data<Arc<AppState>>, path: web::Path<String>) -> HttpResponse {
    let customer_id = match super::auth::get_customer_id(&req, &state).await {
        Some(id) => id,
        None => return HttpResponse::Unauthorized().json(serde_json::json!({"error": "Not authenticated"})),
    };

    let id = path.into_inner();
    let _claim_guard = state.domain_claim_lock.lock().await;
    let services = state.services.list().await;

    enum DeleteError {
        NotFound,
        Store(String),
    }
    impl From<String> for DeleteError {
        fn from(s: String) -> Self { Self::Store(s) }
    }

    let services_snap = services.clone();
    let (removed, still_referenced, same_service_still_uses) = match state.domains.try_update_with(|items| -> Result<(Domain, bool, bool), DeleteError> {
        let pos = items.iter().position(|d| d.id == id && d.customer_id == customer_id)
            .ok_or(DeleteError::NotFound)?;
        let dom = items.remove(pos);
        let norm_key = normalize_domain_key(&dom.name);
        let still_ref = domain_still_referenced_after_delete(&dom.name, None, &services_snap, items);
        let same_svc_ref = services_snap.iter().any(|s| s.id == dom.service_id && normalize_domain_key(&s.domain) == norm_key)
            || items.iter().any(|d| d.service_id == dom.service_id && normalize_domain_key(&d.name) == norm_key);
        Ok((dom, still_ref, same_svc_ref))
    }).await {
        Ok(v) => v,
        Err(DeleteError::NotFound) => return HttpResponse::NotFound().json(serde_json::json!({"error": "Domain not found"})),
        Err(DeleteError::Store(e)) => return HttpResponse::InternalServerError().json(serde_json::json!({"error": e})),
    };

    let valid_domain = normalize_and_validate_domain(&removed.name).ok();
    if let Some(svc) = services.iter().find(|s| s.id == removed.service_id) {
        // DirectAdmin backend — delete domain via DA API only if nothing else still references it
        if svc.backend == ServiceBackend::DirectAdmin && !svc.da_instance_id.is_empty() {
            if !still_referenced && let Some(ref dn) = valid_domain {
                let instances = state.da_instances.list().await;
                if let Some(da_inst) = instances.iter().find(|i| i.id == svc.da_instance_id) {
                    let pass = crate::wolfhost::provisioning::directadmin::deobfuscate_password(&da_inst.admin_password_enc);
                    let da = crate::wolfhost::provisioning::directadmin::DaClient::new(&da_inst.url, &da_inst.admin_user, &pass);
                    if let Err(e) = da.delete_domain(&svc.da_username, dn).await {
                        log::error!("DA delete domain failed: {}", e);
                    }
                }
            }
        } else if let Some(dn) = valid_domain {
            let container = svc.container_name.clone();
            let node_id = svc.server_node.clone();
            let container_ip = svc.container_ip.clone();

            if !same_service_still_uses || !still_referenced {
                tokio::spawn(async move {
                    // Remove Apache vhost from container only if this service no longer uses it
                    if !same_service_still_uses && !container.is_empty() {
                        let rm_cmd = format!(
                            "rm -f /etc/apache2/sites-enabled/{dn}.conf /etc/apache2/sites-available/{dn}.conf /etc/httpd/conf.d/{dn}.conf 2>/dev/null; \
                             systemctl reload apache2 2>/dev/null || systemctl reload httpd 2>/dev/null",
                            dn = dn
                        );
                        container_exec(&container, &rm_cmd, &node_id).await.ok();
                    }

                    // Remove shared host nginx proxy, cert, and DNS zone only if no service/domain still references it
                    if !still_referenced {
                        crate::wolfhost::provisioning::container::teardown_proxy(&dn, &container_ip).ok();
                        crate::wolfhost::provisioning::dns::delete_zone(&dn).ok();
                    }

                    log::info!("Domain {} removed (still_referenced: {})", dn, still_referenced);
                });
            }
        }
    }

    HttpResponse::Ok().json(serde_json::json!({"status": "deleted"}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::{test, App};
    use crate::wolfhost::config::WolfHostConfig;
    use crate::wolfhost::models::service::{BillingCycle, HostingService, ServiceStatus, ServiceUsage};

    fn make_service(id: &str, customer_id: &str, domain: &str, container_name: &str) -> HostingService {
        HostingService {
            id: id.to_string(),
            customer_id: customer_id.to_string(),
            plan_id: "plan1".to_string(),
            domain: domain.to_string(),
            status: ServiceStatus::Active,
            billing_cycle: BillingCycle::Monthly,
            next_billing: String::new(),
            server_node: String::new(),
            home_dir: String::new(),
            container_name: container_name.to_string(),
            container_ip: "10.0.0.2".to_string(),
            host_ip: "1.2.3.4".to_string(),
            host_hostname: String::new(),
            ftp_port: 0,
            usage: ServiceUsage::default(),
            backend: ServiceBackend::Native,
            da_instance_id: String::new(),
            da_username: String::new(),
            created_at: "2026-01-01T00:00:00Z".to_string(),
            expires_at: String::new(),
        }
    }

    async fn setup_test_state() -> (Arc<AppState>, String, String, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("wolfhost-domain-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = WolfHostConfig::default();
        cfg.data_dir = dir.to_string_lossy().to_string();
        cfg.database.enabled = false;
        let state = crate::wolfhost::build_state(cfg).await;

        state.services.update_with(|items| {
            items.push(make_service("svc_alice", "alice", "alice.example.com", "c_alice"));
            items.push(make_service("svc_bob", "bob", "victim.example.com", "c_bob"));
        }).await.unwrap();

        state.domains.update_with(|items| {
            items.push(Domain {
                id: "dom_bob_addon".to_string(),
                service_id: "svc_bob".to_string(),
                customer_id: "bob".to_string(),
                name: "bob-addon.example.org".to_string(),
                domain_type: DomainType::Addon,
                document_root: "/var/www/html".to_string(),
                dns_records: Vec::new(),
                status: DomainStatus::Active,
                created_at: "2026-01-02T00:00:00Z".to_string(),
            });
        }).await.unwrap();

        let alice_tok = state.portal_sessions.create_session("alice").await;
        let bob_tok = state.portal_sessions.create_session("bob").await;
        (state, alice_tok, bob_tok, dir)
    }

    #[actix_web::test]
    async fn test_cross_tenant_domain_authorization() {
        let (state, alice_tok, _bob_tok, dir) = setup_test_state().await;
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(state.clone()))
                .configure(crate::wolfhost::portal::configure),
        )
        .await;

        // 1. Exact cross-tenant claim blocked (409)
        let req = test::TestRequest::post()
            .uri("/api/domains")
            .insert_header(("Authorization", format!("Bearer {}", alice_tok)))
            .set_json(serde_json::json!({
                "service_id": "svc_alice",
                "name": "victim.example.com"
            }))
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 409);

        // 2. Uppercase + trailing dot cross-tenant claim blocked (409)
        let req = test::TestRequest::post()
            .uri("/api/domains")
            .insert_header(("Authorization", format!("Bearer {}", alice_tok)))
            .set_json(serde_json::json!({
                "service_id": "svc_alice",
                "name": "VICTIM.EXAMPLE.COM."
            }))
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 409);

        // 3. www. subdomain cross-tenant claim blocked (409)
        let req = test::TestRequest::post()
            .uri("/api/domains")
            .insert_header(("Authorization", format!("Bearer {}", alice_tok)))
            .set_json(serde_json::json!({
                "service_id": "svc_alice",
                "name": "www.victim.example.com"
            }))
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 409);

        // 4. Cross-tenant subdomain claim blocked (409)
        let req = test::TestRequest::post()
            .uri("/api/domains")
            .insert_header(("Authorization", format!("Bearer {}", alice_tok)))
            .set_json(serde_json::json!({
                "service_id": "svc_alice",
                "name": "api.victim.example.com",
                "domain_type": "subdomain"
            }))
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 409);

        // 5. Cross-tenant addon domain claim blocked (409)
        let req = test::TestRequest::post()
            .uri("/api/domains")
            .insert_header(("Authorization", format!("Bearer {}", alice_tok)))
            .set_json(serde_json::json!({
                "service_id": "svc_alice",
                "name": "bob-addon.example.org",
                "domain_type": "addon"
            }))
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 409);

        // 6. Cross-tenant SSL certificate request blocked (403)
        let req = test::TestRequest::post()
            .uri("/api/certificates")
            .insert_header(("Authorization", format!("Bearer {}", alice_tok)))
            .set_json(serde_json::json!({
                "service_id": "svc_alice",
                "domain": "victim.example.com"
            }))
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 403);

        // 7. Cross-tenant DNS PUT and DELETE blocked (403)
        let req = test::TestRequest::put()
            .uri("/api/dns/records")
            .insert_header(("Authorization", format!("Bearer {}", alice_tok)))
            .set_json(serde_json::json!({
                "domain": "victim.example.com",
                "name": "@",
                "type": "A",
                "content": "9.9.9.9"
            }))
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 403);

        let req = test::TestRequest::delete()
            .uri("/api/dns/records")
            .insert_header(("Authorization", format!("Bearer {}", alice_tok)))
            .set_json(serde_json::json!({
                "domain": "victim.example.com",
                "name": "@",
                "type": "A",
                "content": "1.2.3.4"
            }))
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 403);

        // 8. Cross-tenant pointer create (409) and delete (403) blocked
        let req = test::TestRequest::post()
            .uri("/api/pointers")
            .insert_header(("Authorization", format!("Bearer {}", alice_tok)))
            .set_json(serde_json::json!({
                "target": "alice.example.com",
                "from": "victim.example.com"
            }))
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 409);

        let req = test::TestRequest::delete()
            .uri("/api/pointers")
            .insert_header(("Authorization", format!("Bearer {}", alice_tok)))
            .set_json(serde_json::json!({
                "target": "alice.example.com",
                "from": "victim.example.com"
            }))
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 403);

        // 9. Cross-tenant email account creation blocked (403)
        let req = test::TestRequest::post()
            .uri("/api/email-accounts")
            .insert_header(("Authorization", format!("Bearer {}", alice_tok)))
            .set_json(serde_json::json!({
                "service_id": "svc_alice",
                "address": "admin@victim.example.com",
                "password": "Password123!"
            }))
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 403);

        // 10. Invalid domain and document_root rejected (400)
        let req = test::TestRequest::post()
            .uri("/api/domains")
            .insert_header(("Authorization", format!("Bearer {}", alice_tok)))
            .set_json(serde_json::json!({
                "service_id": "svc_alice",
                "name": "evil.com;id"
            }))
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 400);

        let req = test::TestRequest::post()
            .uri("/api/domains")
            .insert_header(("Authorization", format!("Bearer {}", alice_tok)))
            .set_json(serde_json::json!({
                "service_id": "svc_alice",
                "name": "alice-new.example.net",
                "document_root": "/var/www/../etc"
            }))
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 400);

        // 11. Legitimate creates succeed (201) and duplicate own returns 409
        // Clear container_name on Alice's service so legitimate create does not spawn shell/nginx/pdns calls.
        state.services.update_with(|items| {
            if let Some(s) = items.iter_mut().find(|s| s.id == "svc_alice") {
                s.container_name.clear();
            }
        }).await.unwrap();

        let req = test::TestRequest::post()
            .uri("/api/domains")
            .insert_header(("Authorization", format!("Bearer {}", alice_tok)))
            .set_json(serde_json::json!({
                "service_id": "svc_alice",
                "name": "Alice-New.Example.NET."
            }))
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 201);

        let req = test::TestRequest::post()
            .uri("/api/domains")
            .insert_header(("Authorization", format!("Bearer {}", alice_tok)))
            .set_json(serde_json::json!({
                "service_id": "svc_alice",
                "name": "alice-new.example.net"
            }))
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 409);

        // 12. Legacy poisoned duplicate row: DNS rejected (403) and deleting poisoned row leaves victim intact
        state.domains.update_with(|items| {
            items.push(Domain {
                id: "dom_alice_poison".to_string(),
                service_id: "svc_alice".to_string(),
                customer_id: "alice".to_string(),
                name: "victim.example.com".to_string(),
                domain_type: DomainType::Addon,
                document_root: "/var/www/html".to_string(),
                dns_records: Vec::new(),
                status: DomainStatus::Active,
                created_at: "2026-02-01T00:00:00Z".to_string(),
            });
        }).await.unwrap();

        let req = test::TestRequest::put()
            .uri("/api/dns/records")
            .insert_header(("Authorization", format!("Bearer {}", alice_tok)))
            .set_json(serde_json::json!({
                "domain": "victim.example.com",
                "name": "@",
                "type": "A",
                "content": "9.9.9.9"
            }))
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 403);

        let req = test::TestRequest::delete()
            .uri("/api/domains/dom_alice_poison")
            .insert_header(("Authorization", format!("Bearer {}", alice_tok)))
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 200);

        // Victim's service still owns victim.example.com and Alice's poisoned row is gone
        let domains_after = state.domains.list().await;
        assert!(!domains_after.iter().any(|d| d.id == "dom_alice_poison"));
        assert!(domains_after.iter().any(|d| d.id == "dom_bob_addon"));
        let services_after = state.services.list().await;
        assert!(services_after.iter().any(|s| s.id == "svc_bob" && s.domain == "victim.example.com"));

        // Non-existent domain delete returns 404
        let req = test::TestRequest::delete()
            .uri("/api/domains/does-not-exist")
            .insert_header(("Authorization", format!("Bearer {}", alice_tok)))
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 404);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
