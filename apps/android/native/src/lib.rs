//! Translate Android link properties into the same route plan used by the daemon.
use std::net::IpAddr;

use ipnet::IpNet;
use jni::JNIEnv;
use jni::objects::{JClass, JString};
use jni::sys::jstring;
use pvpn_core::config::{Config, RoutingMode};
use pvpn_core::plan::{PlanInput, RoutePlan, plan_routes};
use pvpn_core::policy::RoutingPolicy;
use pvpn_core::rules::RuleAction;

#[cfg(unix)]
mod bridge;
use serde::Deserialize;

#[derive(Clone, Default, Deserialize)]
#[serde(default)]
struct Request {
    mode: RoutingMode,
    campus: bool,
    campus_domain: bool,
    direct_dns: Vec<std::net::SocketAddr>,
    network: u64,
    mtu: usize,
    addresses: Vec<IpAddr>,
    include: String,
    exclude: String,
    transport: Vec<IpAddr>,
    protected: Vec<IpNet>,
    vpn_dns: Vec<IpAddr>,
    server_excludes: Vec<IpNet>,
    tunnel_v4: bool,
    tunnel_v6: bool,
}

fn policy(request: &Request) -> Result<RoutingPolicy, String> {
    let mut config = Config::default();
    config.routing.mode = request.mode;
    config
        .set_rule_enabled("postech-cidr", request.campus)
        .map_err(|e| e.to_string())?;
    config
        .set_rule_enabled("postech-domain", request.campus_domain)
        .map_err(|e| e.to_string())?;
    for (rules, action) in [
        (&request.include, RuleAction::Vpn),
        (&request.exclude, RuleAction::Direct),
    ] {
        for value in rules.split_whitespace() {
            config
                .add_custom_rule(value, action)
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(RoutingPolicy::from_config(&config))
}

impl Request {
    fn input(&self) -> PlanInput {
        PlanInput {
            transport: self.transport.clone(),
            protected: self.protected.clone(),
            vpn_dns: self.vpn_dns.clone(),
            server_excludes: self.server_excludes.clone(),
            tunnel_v4: self.tunnel_v4,
            tunnel_v6: self.tunnel_v6,
            ..Default::default()
        }
    }
}

fn route_plan(request: Request) -> Result<RoutePlan, String> {
    Ok(plan_routes(&policy(&request)?, &request.input()))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_bpvpn_android_Routes_plan(
    mut env: JNIEnv,
    _: JClass,
    request: JString,
) -> jstring {
    let result = (|| {
        let json: String = env.get_string(&request).map_err(|e| e.to_string())?.into();
        let input = serde_json::from_str(&json).map_err(|e| e.to_string())?;
        serde_json::to_string(&route_plan(input)?).map_err(|e| e.to_string())
    })();
    match result {
        Ok(json) => env
            .new_string(json)
            .map(|s| s.into_raw())
            .unwrap_or(std::ptr::null_mut()),
        Err(message) => {
            let _ = env.throw_new("java/lang/IllegalArgumentException", message);
            std::ptr::null_mut()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_link_properties_preserve_transport_and_exclusions() {
        let input = serde_json::from_str(
            r#"{"campus":true,"tunnel_v4":true,
            "transport":["141.223.253.123"],"vpn_dns":["10.0.0.53"],
            "exclude":"141.223.3.0/24","include":"192.0.2.0/24"}"#,
        )
        .unwrap();
        let plan = route_plan(input).unwrap();
        for (ip, tunneled) in [
            ("141.223.2.1", true),
            ("192.0.2.1", true),
            ("10.0.0.53", true),
            ("141.223.253.123", false),
            ("141.223.3.1", false),
        ] {
            assert_eq!(plan.routes_through_tunnel(ip.parse().unwrap()), tunneled);
        }
    }
}
