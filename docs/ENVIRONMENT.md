# Environment variables

On its first start, when its configuration file does not exist, `netronymd` writes one from these
variables. When `auth.json` has no users yet, it also creates the administrator from them. After
that, the variables are not read again: the configuration file and the web UI own the settings
(every setting is in [CONFIGURATION.md](CONFIGURATION.md)).

Lists are comma-separated. Booleans are `true`/`false` (also `yes`/`no`, `1`/`0`, `on`/`off`). A
value that doesn't fit stops the first start with a message naming the variable.

| Variable | Sets |
| --- | --- |
| `NETRONYM_DATA_DIR` | `data_dir` |
| `NETRONYM_SERVER_DOMAIN` | `server_domain` |
| `NETRONYM_DNS_LISTEN` | `listen` (`address:port` list) |
| `NETRONYM_PREFER_IPV6` | `[recursion] ipv6 = "preferred"` |
| `NETRONYM_UPDATE_CHECK` | `[update_check] enabled` (`false` turns the daily check off) |
| `NETRONYM_WEB_ADDRESSES` | the web service's addresses (default all) |
| `NETRONYM_WEB_HTTP_PORT` | `[http] listen` port (default 8053) |
| `NETRONYM_WEB_ENABLE_HTTPS` | `[http] https_listen` on |
| `NETRONYM_WEB_HTTPS_PORT` | its port (default 8453) |
| `NETRONYM_WEB_HTTP_TO_HTTPS_REDIRECT` | `[http] redirect_to_https` |
| `NETRONYM_WEB_TLS_CERTIFICATE`, `NETRONYM_WEB_TLS_PRIVATE_KEY` | `[http] certificate`, `private_key` (PEM; else self-signed) |
| `NETRONYM_WEB_TRUSTED_PROXIES` | `[http] trusted_proxies` |
| `NETRONYM_DNS_OVER_HTTP` | `doh_plain_listen = ["0.0.0.0:8054"]` |
| `NETRONYM_RECURSION` | `[recursion] mode` |
| `NETRONYM_RECURSION_ACL` | `[recursion] acl` (`!` denies) |
| `NETRONYM_ENABLE_BLOCKING` | `[filtering] protection` |
| `NETRONYM_BLOCKING_REPORT` | `[filtering] blocking_report` |
| `NETRONYM_BLOCK_LIST_URLS` | filter lists (a leading `!` makes an allow list) |
| `NETRONYM_FORWARDERS` | `[forwarding] forwarders` |
| `NETRONYM_FORWARDER_PROTOCOL` | their protocol: `udp`, `tcp`, `tls`, `https`, `quic` |
| `NETRONYM_LOG_DIR` | `[log] dir` |
| `NETRONYM_LOG_MAX_FILES` | `[log] max_files` |
| `NETRONYM_QUERY_LOG_RETENTION_DAYS` | `[query_log] retention_days` |
| `NETRONYM_STATS_RETENTION_DAYS` | `[statistics] retention_days` |
| `NETRONYM_ADMIN_USERNAME` | the administrator's name (default `admin`) |
| `NETRONYM_ADMIN_PASSWORD` | the administrator's password |
| `NETRONYM_ADMIN_PASSWORD_FILE` | the same, read from a file (container secrets) |
| `NETRONYM_OIDC_ENABLED` | `[http.oidc] enabled` |
| `NETRONYM_OIDC_ISSUER` | `[http.oidc] issuer` |
| `NETRONYM_OIDC_CLIENT_ID` | `[http.oidc] client_id` |
| `NETRONYM_OIDC_CLIENT_SECRET` | `[http.oidc] client_secret` |
| `NETRONYM_OIDC_CLIENT_SECRET_FILE` | `[http.oidc] client_secret_file` (the path is kept, not the secret) |
| `NETRONYM_OIDC_METADATA_URL` | `[http.oidc] metadata_url` |
| `NETRONYM_OIDC_SCOPES` | `[http.oidc] scopes` (comma separated; `openid` and `profile` are added) |
| `NETRONYM_OIDC_ALLOW_SIGNUP` | `[http.oidc] allow_signup` |
| `NETRONYM_OIDC_SIGNUP_ONLY_MAPPED` | `[http.oidc] signup_only_mapped` |
| `NETRONYM_OIDC_GROUP_MAP` | `[http.oidc] group_map` (`Admins:Administrators,Helpdesk:Operators`) |
| `NETRONYM_LDAP_ENABLED` | `[http.ldap] enabled` |
| `NETRONYM_LDAP_SERVER` | `[http.ldap] server` |
| `NETRONYM_LDAP_PORT` | `[http.ldap] port` |
| `NETRONYM_LDAP_TLS` | `[http.ldap] tls`: `ldaps` (the default), `starttls` or `none` |
| `NETRONYM_LDAP_IGNORE_TLS_ERRORS` | `[http.ldap] ignore_tls_errors` |
| `NETRONYM_LDAP_BIND_DN` | `[http.ldap] bind_dn` |
| `NETRONYM_LDAP_BIND_PASSWORD` | `[http.ldap] bind_password` |
| `NETRONYM_LDAP_BIND_PASSWORD_FILE` | `[http.ldap] bind_password_file` |
| `NETRONYM_LDAP_SEARCH_BASE` | `[http.ldap] search_base` |
| `NETRONYM_LDAP_USER_FILTER` | `[http.ldap] user_filter` (`{username}` is the login name) |
| `NETRONYM_LDAP_GROUP_ATTRIBUTE` | `[http.ldap] group_attribute` |
| `NETRONYM_LDAP_ALLOW_SIGNUP` | `[http.ldap] allow_signup` |
| `NETRONYM_LDAP_SIGNUP_ONLY_MAPPED` | `[http.ldap] signup_only_mapped` |
| `NETRONYM_LDAP_GROUP_MAP` | `[http.ldap] group_map` |

Without an administrator password, the first start logs a setup code, and the web UI asks for
it before creating the first user.

Two variables are read on every start:
- `NETRONYM_LOG` sets the log filter on standard error (`info` by default; `debug`, or
  `netronym_server=debug,info`).
- `NETRONYM_RUN_AS_ROOT=1` keeps the Debian-based container image running as root instead of
  switching to the `netronym` user (uid 8053 in the images).

[packaging/netronym.env](../packaging/netronym.env) lists every variable with its default,
ready to copy to `/etc/default/netronym` or next to a compose file.
