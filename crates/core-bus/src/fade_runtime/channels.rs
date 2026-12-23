use super::*;
use wpmmcc_protocol::{SignedChannelMessage, normalize_channel_origin};

fn invalid(message: &str) -> CommandError {
    fade_err(ErrorCode::InvalidParams, message, "")
}

fn origin(raw: &str) -> Result<String, CommandError> {
    normalize_channel_origin(raw).map_err(|msg| invalid(&msg))
}

fn endpoint(root: &str, id: &str, action: &str) -> Result<String, CommandError> {
    if !id.starts_with("chn_")
        || id.len() > 80
        || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(invalid("无效的频道编号"));
    }
    Ok(format!("{root}/{id}/{action}"))
}

async fn send(request: reqwest::RequestBuilder) -> Result<Value, CommandError> {
    let unavailable = || {
        fade_err(
            ErrorCode::EnvUnavailable,
            "频道请求失败或响应无效",
            "请检查网络和服务地址。",
        )
    };
    let mut response = request.send().await.map_err(|_| unavailable())?;
    let status = response.status();
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| unavailable())? {
        if bytes.len() + chunk.len() > 4 * 1024 * 1024 {
            return Err(unavailable());
        }
        bytes.extend_from_slice(&chunk);
    }
    let body: Value = serde_json::from_slice(&bytes).map_err(|_| unavailable())?;
    if !status.is_success() || body["ok"] != true {
        return Err(fade_err(
            ErrorCode::AuthScopeViolation,
            body["error"]
                .as_str()
                .or(body["message"].as_str())
                .unwrap_or("频道请求被拒绝"),
            format!("HTTP {}", status.as_u16()),
        ));
    }
    Ok(body)
}

fn handoff(
    body: &Value,
    id: &str,
    address: &str,
    field: &str,
) -> Result<SignedChannelMessage, CommandError> {
    if body["channel_id"] != id
        || body["homepage_url"] != address
        || body["instance_id"].as_str().is_none_or(str::is_empty)
    {
        return Err(invalid("频道地址或实例已变更，请刷新后重新核对"));
    }
    serde_json::from_value(body[field].clone()).map_err(|_| invalid("缺少官网签名消息"))
}

impl CommandBus {
    pub(super) async fn channel_request(
        &self,
        reg: &mut PersistedFadeRegistry,
        request: CommandRequest,
    ) -> Result<Value, CommandError> {
        use CommandRequest::*;
        if let ChannelDirectory { query, offset } = request {
            let base = origin(&self.resolve_cloud_api_base_url(None))?;
            let client = Self::build_org_http_client(&base, 12)?;
            return send(client.get(format!("{base}/v1/channels")).query(&[
                ("query", query.unwrap_or_default()),
                ("offset", offset.unwrap_or_default().to_string()),
                ("limit", "20".to_string()),
            ]))
            .await;
        }
        let (base, token) = self.require_cloud_session()?;
        let root = format!("{}/v1/channels", origin(&base)?);
        let client = Self::build_org_http_client(&base, 12)?;
        let post = |id: &str, action: &str| -> Result<_, CommandError> {
            Ok(client
                .post(endpoint(&root, id, action)?)
                .bearer_auth(&token))
        };
        match request {
            ChannelJoined => send(client.get(format!("{root}/joined")).bearer_auth(token)).await,
            ChannelApply {
                channel_id,
                login_handle,
                note,
            } => {
                send(
                    post(&channel_id, "applications")?
                        .json(&json!({"login_handle":login_handle,"note":note})),
                )
                .await
            }
            ChannelUnbind { channel_id } => {
                send(
                    client
                        .delete(endpoint(&root, &channel_id, "binding")?)
                        .bearer_auth(token),
                )
                .await
            }
            ChannelEnter {
                channel_id,
                homepage_url,
            } => {
                let address = origin(&homepage_url)?;
                let body = send(post(&channel_id, "sso-grant")?).await?;
                let grant = handoff(&body, &channel_id, &address, "sso_grant")?;
                let channel = Self::build_org_http_client(&address, 12)?;
                let login = send(
                    channel
                        .post(format!("{address}/v1/channel/auth/sso-exchange"))
                        .json(&json!({
                            "sso_grant":grant, "device_id":reg.device_id
                        })),
                )
                .await?;
                if login["org_instance_id"] != body["instance_id"] {
                    return Err(invalid("登录响应不属于目标频道实例"));
                }
                self.finish_channel_login(reg, address, channel, login, None, Some(false))
                    .await
            }
            ChannelBind {
                channel_id,
                homepage_url,
                password,
            } => {
                let address = origin(&homepage_url)?;
                let ws = reg
                    .workspaces
                    .iter()
                    .find(|w| {
                        w.workspace_id == reg.active_workspace_id
                            && w.connection_state == FadeConnectionState::ActiveOnline
                            && w.org_server_url.as_deref() == Some(&address)
                    })
                    .ok_or_else(|| invalid("请先使用已有频道成员账号连接该地址并切换至对应空间"))?;
                let session = reg
                    .org_tokens
                    .get(&ws.workspace_id)
                    .ok_or_else(|| invalid("请重新登录频道"))?;
                let body = send(post(&channel_id, "bind-challenge")?).await?;
                let challenge = handoff(&body, &channel_id, &address, "bind_challenge")?;
                if ws.org_instance_id.as_deref() != body["instance_id"].as_str() {
                    return Err(invalid("当前工作空间不是目标频道"));
                }
                let channel = Self::build_org_http_client(&address, 15)?;
                send(
                    channel
                        .post(format!("{address}/v1/channel/auth/official-binding"))
                        .bearer_auth(session)
                        .json(&json!({"bind_challenge":challenge,"password":password})),
                )
                .await?;
                Ok(json!({"bound":true}))
            }
            _ => Err(invalid("不是频道命令")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn channel_bind_password_is_not_queued() {
        let request = CommandRequest::ChannelBind {
            channel_id: "chn_a".into(),
            homepage_url: "https://channel.test".into(),
            password: "test-passphrase".into(),
        };
        let queued = crate::redact_request_json_for_queue(&request);
        assert!(queued.contains("chn_a") && !queued.contains("test-passphrase"));
    }

    #[test]
    fn channel_handoff_pins_user_selected_destination() {
        let body = json!({"channel_id":"chn_a","instance_id":"inst","homepage_url":"https://channel.test","sso_grant":{"payload":"data","signature_b64":"signature"}});
        assert!(handoff(&body, "chn_a", "https://channel.test", "sso_grant").is_ok());
        assert!(handoff(&body, "chn_b", "https://channel.test", "sso_grant").is_err());
        assert!(handoff(&body, "chn_a", "https://other.test", "sso_grant").is_err());
        assert!(endpoint("https://portal.test", "chn_../other", "binding").is_err());
        assert!(origin("http://channel.test").is_err());
    }
}
