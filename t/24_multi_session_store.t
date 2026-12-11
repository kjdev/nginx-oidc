use Test::Nginx::Socket::Lua 'no_plan';

no_root_location();
no_shuffle();

run_tests();

__DATA__

=== multi session_store: a provider bound to the first store keeps its session
# Defining a second oidc_session_store reallocates the session store array.
# A provider that bound the first store while parsing keeps a pointer to the
# stale copy, whose operations are never initialized, so saving the session
# after the callback fails and the authenticated request never succeeds.
--- http_config
    lua_package_path "$TEST_NGINX_LUA_DIR/?.lua;;";
    lua_shared_dict cookie_dict 1m;
    include $TEST_NGINX_CONF_DIR/test-provider-multi-store.conf;
    include $TEST_NGINX_CONF_DIR/server-app.conf;
    include $TEST_NGINX_CONF_DIR/stub-idp.conf;
--- config
    include $TEST_NGINX_CONF_DIR/location-fetch.conf;

    location = /a {
        auth_oidc multi_store_provider_a;
        proxy_pass http://app;
    }

    location = /b {
        auth_oidc multi_store_provider_b;
        proxy_pass http://app;
    }

    location = /test-session-reuse {
        auth_oidc off;
        content_by_lua_block {
            local http = require "resty.http"
            local httpc = http.new()
            local target = ngx.var.arg_target

            local res, err = httpc:request_uri(
                "http://127.0.0.1:1984/" .. target,
                { follow_redirects = false })
            if not res then
                ngx.log(ngx.ERR, "Failed: ", err)
                return
            end

            local temp_cookie = res.headers["Set-Cookie"]
            local authorize_url = res.headers["Location"]

            res, err = httpc:request_uri(authorize_url,
                                         { follow_redirects = false })
            if not res then
                ngx.log(ngx.ERR, "Failed: ", err)
                return
            end

            res, err = httpc:request_uri(res.headers["Location"], {
                headers = { ["Cookie"] = temp_cookie },
                follow_redirects = false,
            })
            if not res then
                ngx.log(ngx.ERR, "Failed: ", err)
                return
            end

            local session_cookie = res.headers["Set-Cookie"]

            res, err = httpc:request_uri(
                "http://127.0.0.1:1984/" .. target, {
                    headers = { ["Cookie"] = session_cookie },
                    follow_redirects = false,
                })
            if not res then
                ngx.log(ngx.ERR, "Failed: ", err)
                return
            end

            ngx.status = res.status
            ngx.print("status=" .. res.status)
        }
    }
--- request eval
["GET /test-session-reuse?target=a", "GET /test-session-reuse?target=b"]
--- error_code eval
[200, 200]
--- response_body eval
["status=200", "status=200"]
--- no_error_log
[alert]
[crit]
[emerg]
