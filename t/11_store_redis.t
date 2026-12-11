use Test::Nginx::Socket::Lua 'no_plan';

no_root_location();
no_shuffle();

run_tests();

# 'ACL SETUSER default off' in a test would break every later unauthenticated
# redis-cli call, so always restore it, even when a test fails.
END {
  # system() overwrites $?, which would turn the exit status into a failure
  # when Redis is not running and the tests are skipped.
  local $?;
  system "redis-cli --user oidc_nopass --pass x ACL SETUSER default on >/dev/null 2>&1";
  system "redis-cli ACL DELUSER oidc_user oidc_nopass >/dev/null 2>&1";
}

__DATA__

=== redis
--- skip_eval
1: {
  use IO::Socket::INET;
  my $s = IO::Socket::INET->new(
    PeerAddr => '127.0.0.1',
    PeerPort => 6379,
    Timeout  => 0.1,
  );
  if ($s) {
    close $s;
    undef;
  } else {
    "Redis (6379) is not listening";
  }
}
--- init
system "redis-cli --user oidc_nopass --pass x ACL SETUSER default on >/dev/null 2>&1";
system "redis-cli flushall"
--- http_config
    lua_package_path "$TEST_NGINX_LUA_DIR/?.lua;;";
    lua_shared_dict cookie_dict 1m;
    include $TEST_NGINX_CONF_DIR/test-provider-redis.conf;
    include $TEST_NGINX_CONF_DIR/server-app.conf;
    include $TEST_NGINX_CONF_DIR/stub-idp.conf;
--- config
    include $TEST_NGINX_CONF_DIR/location-fetch.conf;
    auth_oidc test_redis_provider;
    include $TEST_NGINX_CONF_DIR/location-test.conf;
--- request
GET /test
--- error_code: 200
--- response_body_like
authenticate:1
id-token:.*
access-token:.*
userinfo:\{.*\}
user id is user-identifier
user email is test\@example\.com
user algorithm is RS256

=== redis username with password
--- skip_eval
1: {
  use IO::Socket::INET;
  my $s = IO::Socket::INET->new(
    PeerAddr => '127.0.0.1',
    PeerPort => 6379,
    Timeout  => 0.1,
  );
  if ($s) {
    close $s;
    undef;
  } else {
    "Redis (6379) is not listening";
  }
}
--- init
system "redis-cli flushall";
system "redis-cli ACL SETUSER oidc_user on '>oidc_pass' '~*' '&*' '+\@all'"
--- http_config
    lua_package_path "$TEST_NGINX_LUA_DIR/?.lua;;";
    lua_shared_dict cookie_dict 1m;
    oidc_session_store redis_user_store {
        type redis;
        hostname 127.0.0.1;
        port 6379;
        username "oidc_user";
        password "oidc_pass";
        ttl 1h;
        prefix "oidc:";
    }
    oidc_provider test_redis_user_provider {
        issuer "http://127.0.0.1:8888";
        client_id "test";
        client_secret "b028e7a42bbb072acf09ed342e760627";
        redirect_uri "http://127.0.0.1:1984/oidc_callback";
        session_store redis_user_store;
        userinfo on;
    }
    include $TEST_NGINX_CONF_DIR/server-app.conf;
    include $TEST_NGINX_CONF_DIR/stub-idp.conf;
--- config
    include $TEST_NGINX_CONF_DIR/location-fetch.conf;
    auth_oidc test_redis_user_provider;
    include $TEST_NGINX_CONF_DIR/location-test.conf;
--- request
GET /test
--- error_code: 200
--- response_body_like
authenticate:1
id-token:.*
access-token:.*
userinfo:\{.*\}
user id is user-identifier

=== redis username without password
--- skip_eval
1: {
  use IO::Socket::INET;
  my $s = IO::Socket::INET->new(
    PeerAddr => '127.0.0.1',
    PeerPort => 6379,
    Timeout  => 0.1,
  );
  if ($s) {
    close $s;
    undef;
  } else {
    "Redis (6379) is not listening";
  }
}
--- init
system "redis-cli flushall";
system "redis-cli ACL SETUSER oidc_nopass on nopass '~*' '&*' '+\@all'";
system "redis-cli ACL SETUSER default off"
--- http_config
    lua_package_path "$TEST_NGINX_LUA_DIR/?.lua;;";
    lua_shared_dict cookie_dict 1m;
    oidc_session_store redis_nopass_store {
        type redis;
        hostname 127.0.0.1;
        port 6379;
        username "oidc_nopass";
        ttl 1h;
        prefix "oidc:";
    }
    oidc_provider test_redis_nopass_provider {
        issuer "http://127.0.0.1:8888";
        client_id "test";
        client_secret "b028e7a42bbb072acf09ed342e760627";
        redirect_uri "http://127.0.0.1:1984/oidc_callback";
        session_store redis_nopass_store;
        userinfo on;
    }
    include $TEST_NGINX_CONF_DIR/server-app.conf;
    include $TEST_NGINX_CONF_DIR/stub-idp.conf;
--- config
    include $TEST_NGINX_CONF_DIR/location-fetch.conf;
    auth_oidc test_redis_nopass_provider;
    include $TEST_NGINX_CONF_DIR/location-test.conf;
--- request
GET /test
--- error_code: 200
--- response_body_like
authenticate:1
id-token:.*
access-token:.*
userinfo:\{.*\}
user id is user-identifier
