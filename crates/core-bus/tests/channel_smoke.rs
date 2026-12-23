use serde_json::{Value, json};
use std::path::Path;
use wpmmcc_core_bus::{CallerContext, CommandBus, ProfileConfig};
use wpmmcc_protocol::CommandRequest::*;

fn fixture(key: &str) -> String {
    std::env::var(format!("WPMMCC_SMOKE_{key}")).expect("run scripts/channel_smoke.py")
}

async fn dispatch(bus: &CommandBus, request: wpmmcc_protocol::CommandRequest) -> Value {
    let response = bus.dispatch(&CallerContext::HumanUi, None, request).await;
    assert!(response.ok, "{:?}", response.error);
    response.data.unwrap()
}

#[tokio::test]
#[ignore = "requires isolated services created by scripts/channel_smoke.py"]
async fn channel_membership_lifecycle() {
    let addr = |key| format!("http://127.0.0.1:{}", fixture(key).parse::<u16>().unwrap());
    let portal = addr("PORTAL");
    let homepage_url = addr("CHANNEL");
    let channel_id = fixture("ID");
    let root = fixture("ROOT");
    let bus = |profile| {
        CommandBus::new(ProfileConfig::resolve_with_home(
            Path::new(&root),
            Some(profile),
        ))
    };
    let member = bus("member");
    let buyer = bus("buyer");
    for (client, name, key) in [(&member, "member", "MEMBER"), (&buyer, "buyer", "BUYER")] {
        dispatch(
            client,
            CloudLogin {
                api_base_url: portal.clone(),
                email: format!("{name}@example.com"),
                access_token: fixture(key),
            },
        )
        .await;
    }
    let directory = dispatch(
        &member,
        ChannelDirectory {
            query: Some("开源".into()),
            offset: None,
        },
    )
    .await;
    assert_eq!(directory["channels"][0]["channel_id"], channel_id);
    let enter = || ChannelEnter {
        channel_id: channel_id.clone(),
        homepage_url: homepage_url.clone(),
    };
    let denied = async |client: &CommandBus| {
        let result = client
            .dispatch(&CallerContext::HumanUi, None, enter())
            .await;
        assert!(!result.ok);
        assert_eq!(result.error.unwrap().hint, "HTTP 403");
    };
    denied(&buyer).await;
    let application = dispatch(
        &member,
        ChannelApply {
            channel_id: channel_id.clone(),
            login_handle: "tester".into(),
            note: None,
        },
    )
    .await;
    denied(&member).await;
    let id = application["application"]["application_id"]
        .as_str()
        .unwrap();
    let url = format!("{portal}/v1/channels/{channel_id}");
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let review = async |decision: Value| {
        let result = http
            .post(format!("{url}/applications/{id}/review"))
            .bearer_auth(fixture("BUYER"))
            .json(&decision)
            .send()
            .await
            .unwrap();
        assert_eq!(result.status(), 200);
    };
    review(json!({"action":"approve","role":"tester"})).await;
    assert_eq!(
        dispatch(&member, ChannelJoined).await["channels"][0]["can_enter"],
        true
    );
    let entered = dispatch(&member, enter()).await;
    assert_eq!(entered["workspace"]["active_role"], "tester");
    let spaces = dispatch(&member, FadeWorkspaceList).await;
    assert_eq!(
        spaces["active_workspace_id"],
        entered["workspace"]["workspace_id"]
    );
    assert_eq!(spaces["workspaces"].as_array().unwrap().len(), 2);

    let ticket: Value = http
        .post(format!("{url}/sso-grant"))
        .bearer_auth(fixture("MEMBER"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    for status in [200, 409] {
        let resp = http
            .post(format!("{homepage_url}/v1/channel/auth/sso-exchange"))
            .json(&json!({"sso_grant":ticket["sso_grant"]}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), status);
    }
    review(json!({"action":"revoke"})).await;
    denied(&member).await;

    dispatch(
        &buyer,
        FadeWorkspaceConnectOrg {
            org_server_url: homepage_url.clone(),
            login_handle: "admin".into(),
            password: fixture("PASSWORD"),
            device_label: None,
            request_offline_lease: Some(false),
        },
    )
    .await;
    dispatch(
        &buyer,
        ChannelBind {
            channel_id: channel_id.clone(),
            homepage_url: homepage_url.clone(),
            password: fixture("PASSWORD"),
        },
    )
    .await;
    assert_eq!(
        dispatch(&buyer, enter()).await["workspace"]["active_member_login"],
        "admin"
    );
    dispatch(
        &buyer,
        ChannelUnbind {
            channel_id: channel_id.clone(),
        },
    )
    .await;
    denied(&buyer).await;
}
