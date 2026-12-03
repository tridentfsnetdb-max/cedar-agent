use rocket::request::{FromRequest, Outcome};
use rocket_okapi::gen::OpenApiGenerator;
use rocket_okapi::okapi;
use rocket_okapi::okapi::openapi3::{
    Object, Responses, SecurityRequirement, SecurityScheme, SecuritySchemeData,
};
use rocket_okapi::request::{OpenApiFromRequest, RequestHeaderInput};

use crate::config::Config;

const AUTHENTICATION_HEADER: &'static str = "Authorization";

pub struct ApiKey(Option<String>);

impl ApiKey {
    fn validate_matching_header(&self, request: &rocket::Request) -> bool {
        let required_token = self.0.clone();
        if required_token.is_none() {
            return true;
        }
        let token = request.headers().get_one(AUTHENTICATION_HEADER);
        match token {
            Some(token) => token == required_token.unwrap(),
            None => false,
        }
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for ApiKey {
    type Error = ();

    async fn from_request(request: &'r rocket::Request<'_>) -> Outcome<Self, Self::Error> {
        let token = request
            .rocket()
            .state::<Config>()
            .map(|my_config| ApiKey(my_config.authentication.clone()));
        // An evaluator must never become an administrator, including when the
        // legacy administrator API is configured without authentication.
        if is_evaluation_credential(request) {
            return Outcome::Error((rocket::http::Status::Unauthorized, ()));
        }
        match token {
            Some(token) => {
                if token.validate_matching_header(request) {
                    Outcome::Success(token)
                } else {
                    Outcome::Error((rocket::http::Status::Unauthorized, ()))
                }
            }
            None => Outcome::Success(ApiKey(None)),
        }
    }
}

fn is_evaluation_credential(request: &rocket::Request<'_>) -> bool {
    let supplied = request.headers().get_one(AUTHENTICATION_HEADER);
    request.rocket().state::<Config>().and_then(|config| {
        config.evaluation_authentication.as_deref()
    }).map(|expected| !expected.is_empty() && supplied == Some(expected)).unwrap_or(false)
}

pub struct EvaluationKey {
    pub evaluation_only: bool,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for EvaluationKey {
    type Error = ();

    async fn from_request(request: &'r rocket::Request<'_>) -> Outcome<Self, Self::Error> {
        if is_evaluation_credential(request) {
            return Outcome::Success(Self { evaluation_only: true });
        }
        match ApiKey::from_request(request).await {
            Outcome::Success(_) => Outcome::Success(Self { evaluation_only: false }),
            _ => Outcome::Error((rocket::http::Status::Unauthorized, ())),
        }
    }
}

impl<'a> OpenApiFromRequest<'a> for EvaluationKey {
    fn from_request_input(gen: &mut OpenApiGenerator, name: String, required: bool)
        -> rocket_okapi::Result<RequestHeaderInput> {
        <ApiKey as OpenApiFromRequest>::from_request_input(gen, name, required)
    }
    fn get_responses(gen: &mut OpenApiGenerator) -> rocket_okapi::Result<Responses> {
        <ApiKey as OpenApiFromRequest>::get_responses(gen)
    }
}

impl<'a> OpenApiFromRequest<'a> for ApiKey {
    fn from_request_input(
        _gen: &mut OpenApiGenerator,
        _name: String,
        _required: bool,
    ) -> rocket_okapi::Result<RequestHeaderInput> {
        // Setup global requirement for Security scheme
        let security_scheme = SecurityScheme {
            description: Some(
                r#"Optional API key to access, 
            used if the agent was started with authentication configuration."#
                    .to_owned(),
            ),
            // Setup data requirements.
            // This can be part of the `header`, `query` or `cookie`.
            // In this case the header `authorization:` needs to be set.
            data: SecuritySchemeData::ApiKey {
                name: "authorization".to_owned(),
                location: "header".to_owned(),
            },
            extensions: Object::default(),
        };
        // Add the requirement for this route/endpoint
        // This can change between routes.
        let mut security_req = SecurityRequirement::new();
        // Each security requirement needs to be met before access is allowed.
        security_req.insert("ApiKeyAuth".to_owned(), Vec::new());
        // These vvvvvvv-----^^^^^^^^^^ values need to match exactly!
        Ok(RequestHeaderInput::Security(
            "ApiKeyAuth".to_owned(),
            security_scheme,
            security_req,
        ))
    }

    // Optionally add responses
    // Also see `main.rs` part of this.
    fn get_responses(gen: &mut OpenApiGenerator) -> rocket_okapi::Result<Responses> {
        use rocket_okapi::okapi::openapi3::RefOr;
        // Can switch between to the but both are checked if they compile correctly
        Ok(Responses {
            // Recommended and most strait forward.
            // And easy to add or remove new responses.
            responses: okapi::map! {
                "400".to_owned() => RefOr::Object(crate::errors::schemas::bad_request_response(gen)),
                "401".to_owned() => RefOr::Object(crate::errors::schemas::unauthorized_response(gen)),
            },
            ..Default::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use rocket::http::{ContentType, Header, Status};
    use rocket::local::asynchronous::Client;
    use crate::services::data::{memory::MemoryDataStore, DataStore};
    use crate::services::policies::{memory::MemoryPolicyStore, PolicyStore};
    use crate::services::stats::{memory::MemoryStatsStore, StatsStore};

    async fn client(admin: bool) -> Client {
        let mut args = vec!["cedar-agent", "--evaluation-authentication", "test-evaluator"];
        if admin {
            args.extend(["--authentication", "test-administrator"]);
        }
        let config = Config::try_parse_from(args).unwrap();
        Client::tracked(rocket::build().manage(config)
            .manage(Box::new(MemoryPolicyStore::new()) as Box<dyn PolicyStore>)
            .manage(Box::new(MemoryDataStore::new()) as Box<dyn DataStore>)
            .manage(Box::new(MemoryStatsStore::new()) as Box<dyn StatsStore>)
            .manage(cedar_policy::Authorizer::new())
            .mount("/v1", rocket::routes![crate::routes::authorization::is_authorized,
                                          crate::routes::policies::get_policies]))
            .await.unwrap()
    }

    #[tokio::test]
    async fn evaluator_can_evaluate_but_cannot_access_admin_routes() {
        let client = client(true).await;
        let response = client.post("/v1/is_authorized")
            .header(Header::new("Authorization", "test-evaluator"))
            .header(ContentType::JSON)
            .body(r#"{"principal":"Agent::\"reader\"","action":"Action::\"SELECT\"","resource":"Table::\"public.records\""}"#)
            .dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        assert!(response.into_string().await.unwrap().contains("Deny"));
        assert_eq!(client.get("/v1/policies")
            .header(Header::new("Authorization", "test-evaluator"))
            .dispatch().await.status(), Status::Unauthorized);
        assert_eq!(client.get("/v1/policies")
            .header(Header::new("Authorization", "test-administrator"))
            .dispatch().await.status(), Status::Ok);
    }

    #[tokio::test]
    async fn evaluator_cannot_override_entities_or_policies_and_missing_fields_do_not_panic() {
        let client = client(true).await;
        for payload in [r#"{"entities":[]}"#, r#"{"additional_entities":[]}"#,
                        r#"{"policies":"permit(principal,action,resource);"}"#, "{}"] {
            assert_eq!(client.post("/v1/is_authorized")
                .header(Header::new("Authorization", "test-evaluator"))
                .header(ContentType::JSON).body(payload).dispatch().await.status(), Status::BadRequest);
        }
        assert_eq!(client.post("/v1/is_authorized")
            .header(Header::new("Authorization", "wrong"))
            .header(ContentType::JSON).body("{}").dispatch().await.status(), Status::Unauthorized);
    }

    #[tokio::test]
    async fn evaluator_is_restricted_even_when_legacy_admin_authentication_is_disabled() {
        let client = client(false).await;
        assert_eq!(client.get("/v1/policies").dispatch().await.status(), Status::Ok);
        assert_eq!(client.get("/v1/policies")
            .header(Header::new("Authorization", "test-evaluator"))
            .dispatch().await.status(), Status::Unauthorized);
    }
}
