//! Domain pointers / aliases — multiple domain names → same site.
//!
//! DA-backed services proxy to DA; native services get a
//! `ServerAlias` (alias) or a dedicated redirect vhost (pointer) in
//! the container, plus a PowerDNS zone when the platform serves DNS
//! (provisioning::native_tools).

use std::sync::Arc;
use actix_web::{web, HttpRequest, HttpResponse};
use serde::Deserialize;

use crate::wolfhost::AppState;
use crate::wolfhost::models::domain::{
    check_domain_claim_conflict, domain_still_referenced_after_delete,
    normalize_and_validate_domain, normalize_domain_key,
};
use crate::wolfhost::provisioning::native_tools;
use super::da_helper::ToolBackend;

#[derive(Deserialize)]
pub struct DomainQuery { pub domain: String }

#[derive(Deserialize)]
pub struct CreateRequest {
    /// The primary domain the alias should point at.
    pub target: String,
    /// The alias hostname being added.
    pub from: String,
    /// Some DA versions distinguish "alias" (shares everything) from
    /// "pointer" (just a redirect). Default = pointer for safety.
    #[serde(default)] pub is_alias: bool,
}

#[derive(Deserialize)]
pub struct DeleteRequest {
    pub target: String,
    pub from: String,
}

pub async fn list(
    req: HttpRequest,
    state: web::Data<Arc<AppState>>,
    query: web::Query<DomainQuery>,
) -> HttpResponse {
    let backend = match super::da_helper::resolve_backend_for_domain(&req, &state, &query.domain).await {
        Ok(b) => b, Err(r) => return r,
    };
    let result = match backend {
        ToolBackend::Da { client, .. } => client.list_pointers(&query.domain).await,
        ToolBackend::Native { service } => native_tools::list_pointers(&service, &query.domain).await,
    };
    match result {
        Ok(list) => HttpResponse::Ok().json(list),
        Err(e) => HttpResponse::BadGateway().json(serde_json::json!({"error": e})),
    }
}

pub async fn create(
    req: HttpRequest,
    state: web::Data<Arc<AppState>>,
    body: web::Json<CreateRequest>,
) -> HttpResponse {
    let target = match normalize_and_validate_domain(&body.target) {
        Ok(d) => d,
        Err(e) => return HttpResponse::BadRequest().json(serde_json::json!({"error": e})),
    };
    let from = match normalize_and_validate_domain(&body.from) {
        Ok(d) => d,
        Err(e) => return HttpResponse::BadRequest().json(serde_json::json!({"error": e})),
    };
    if from == target {
        return HttpResponse::BadRequest().json(serde_json::json!({"error": "Pointer domain must differ from target domain"}));
    }

    let _claim_guard = state.domain_claim_lock.lock().await;
    let backend = match super::da_helper::resolve_backend_for_domain(&req, &state, &target).await {
        Ok(b) => b, Err(r) => return r,
    };
    let customer_id = match super::auth::get_customer_id(&req, &state).await {
        Some(id) => id,
        None => return HttpResponse::Unauthorized().json(serde_json::json!({"error": "Not authenticated"})),
    };
    let services = state.services.list().await;
    let domains = state.domains.list().await;
    if check_domain_claim_conflict(&from, &customer_id, &services, &domains, None, None).is_some() {
        return HttpResponse::Conflict().json(serde_json::json!({
            "error": "Pointer domain is already claimed or conflicts with an existing domain"
        }));
    }

    let result = match backend {
        ToolBackend::Da { client, .. } => client.create_pointer(&target, &from, body.is_alias).await,
        ToolBackend::Native { service } => {
            let branding = state.config.get_branding();
            native_tools::create_pointer(
                &service,
                &target,
                &from,
                body.is_alias,
                (&branding.ns1, &branding.ns2),
            )
            .await
        }
    };
    match result {
        Ok(_) => HttpResponse::Ok().json(serde_json::json!({"status": "created"})),
        Err(e) => HttpResponse::BadGateway().json(serde_json::json!({"error": e})),
    }
}

pub async fn delete(
    req: HttpRequest,
    state: web::Data<Arc<AppState>>,
    body: web::Json<DeleteRequest>,
) -> HttpResponse {
    let target = match normalize_and_validate_domain(&body.target) {
        Ok(d) => d,
        Err(e) => return HttpResponse::BadRequest().json(serde_json::json!({"error": e})),
    };
    let from = match normalize_and_validate_domain(&body.from) {
        Ok(d) => d,
        Err(e) => return HttpResponse::BadRequest().json(serde_json::json!({"error": e})),
    };
    if from == target {
        return HttpResponse::BadRequest().json(serde_json::json!({"error": "Pointer domain must differ from target domain"}));
    }

    let _claim_guard = state.domain_claim_lock.lock().await;
    let backend = match super::da_helper::resolve_backend_for_domain(&req, &state, &target).await {
        Ok(b) => b, Err(r) => return r,
    };
    let services = state.services.list().await;
    let domains = state.domains.list().await;
    if domain_still_referenced_after_delete(&from, None, &services, &domains) {
        return HttpResponse::Forbidden().json(serde_json::json!({
            "error": "Domain is managed by a service or domain record and cannot be removed as a pointer"
        }));
    }

    let existing_pointers = match &backend {
        ToolBackend::Da { client, .. } => client.list_pointers(&target).await,
        ToolBackend::Native { service } => native_tools::list_pointers(service, &target).await,
    };
    let existing_pointers = match existing_pointers {
        Ok(list) => list,
        Err(e) => return HttpResponse::BadGateway().json(serde_json::json!({"error": e})),
    };
    if !existing_pointers.iter().any(|p| normalize_domain_key(&p.from) == from) {
        return HttpResponse::NotFound().json(serde_json::json!({
            "error": "Pointer not found on target domain"
        }));
    }

    let result = match backend {
        ToolBackend::Da { client, .. } => client.delete_pointer(&target, &from).await,
        ToolBackend::Native { service } => native_tools::delete_pointer(&service, &from).await,
    };
    match result {
        Ok(_) => HttpResponse::Ok().json(serde_json::json!({"status": "deleted"})),
        Err(e) => HttpResponse::BadGateway().json(serde_json::json!({"error": e})),
    }
}
