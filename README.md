# WordPress HTTP API — SSRF-Prone Unsafe Default Behavior

## Summary

A security review of the WordPress HTTP API identified an insecure-by-default behavior in the outbound request handling logic implemented by `WP_Http`.

The issue originates from the `reject_unsafe_urls` option being disabled by default inside `WP_Http::request()`. As a result, plugins, themes, and custom integrations that forward user-controlled URLs into WordPress HTTP helper functions such as `wp_remote_get()` or `wp_remote_post()` may unintentionally become vulnerable to Server-Side Request Forgery (SSRF).

Although WordPress core itself does not expose a directly exploitable SSRF endpoint in the default installation, the framework-level behavior significantly increases the likelihood of downstream SSRF vulnerabilities across the WordPress ecosystem.

This issue is especially relevant because the WordPress HTTP API is widely used by:

* plugins
* themes
* webhook integrations
* feed parsers
* external API connectors
* import/export systems
* SaaS integrations

The current implementation requires developers to explicitly opt into URL safety validation, making protection dependent on correct usage by third-party developers.

---

# Vulnerability Details

## Affected Component

**File:**
`wp-includes/class-wp-http.php`

**Affected Functions:**

* `WP_Http::request()`
* `wp_remote_get()`
* `wp_remote_post()`
* `wp_remote_request()`

---

# Root Cause Analysis

Inside `WP_Http::request()`, the default request configuration initializes the following value:

```php
'reject_unsafe_urls' => apply_filters(
    'http_request_reject_unsafe_urls',
    false,
    $url
),
```

The default value is explicitly set to:

```php
false
```

This means unsafe URL validation is disabled unless the caller manually enables it.

---

## Conditional Validation Logic

URL validation is only performed when the option is explicitly enabled:

```php
if ( $parsed_args['reject_unsafe_urls'] ) {
    $url = wp_http_validate_url( $url );
}
```

As a result:

* localhost destinations remain reachable
* private IP ranges remain reachable
* cloud metadata endpoints remain reachable
* redirect destinations remain insufficiently restricted

unless the developer explicitly opts into protection.

---

# Redirect Validation Weakness

Redirect validation is also tied to the same flag:

```php
if ( function_exists( 'wp_kses_bad_protocol' ) && $parsed_args['reject_unsafe_urls'] ) {
    $options['hooks']->register(
        'requests.before_redirect',
        array( static::class, 'validate_redirects' )
    );
}
```

This means:

* initial requests may target unsafe destinations
* redirected requests may also reach unsafe destinations

when `reject_unsafe_urls` is not enabled.

---

# Request Sink

Outbound requests are ultimately dispatched through:

```php
$requests_response = WpOrg\Requests\Requests::request(
    $url,
    $headers,
    $data,
    $type,
    $options
);
```

This serves as the final SSRF sink.

---

# Security Impact

If plugin or theme developers pass user-controlled input into WordPress HTTP helper functions without enabling URL validation, attackers may force the WordPress server to perform arbitrary outbound requests.

Potential attack targets include:

* `127.0.0.1`
* `localhost`
* RFC1918 private IP ranges
* cloud metadata services
* internal APIs
* Docker daemon APIs
* Redis services
* Elasticsearch nodes
* Consul services
* Kubernetes internal services
* administrative interfaces
* backend microservices

---

# Potential Exploitation Scenarios

## Example Vulnerable Code

```php
wp_remote_get( $_GET['url'] );
```

or:

```php
wp_remote_post( $_POST['endpoint'] );
```

If attacker-controlled input reaches these functions without:

```php
'reject_unsafe_urls' => true
```

the application may become SSRF-prone.

---

# Lab Proof of Concept

## Vulnerable Test Endpoint

```php
<?php

add_action('rest_api_init', function () {

    register_rest_route('lab/v1', '/fetch', [
        'methods'  => 'GET',
        'callback' => function ($request) {

            $url = $request->get_param('url');

            $response = wp_remote_get($url);

            if (is_wp_error($response)) {
                return [
                    'error' => $response->get_error_message()
                ];
            }

            return [
                'code' => wp_remote_retrieve_response_code($response),
                'body' => wp_remote_retrieve_body($response),
            ];
        },
        'permission_callback' => '__return_true',
    ]);

});
```

---

## Local HTTP Listener

```bash
python3 -m http.server 8001
```

---

## SSRF Request

```http
GET /wp-json/lab/v1/fetch?url=http://127.0.0.1:8001/probe
```

---

## Result

The WordPress server successfully performed an outbound request to the localhost service and returned the response body to the client.

This confirms:

* localhost reachability
* unrestricted outbound requests
* absence of default destination validation
* SSRF-capable behavior

---

# CWE Classification

Primary:

* **CWE-918 — Server-Side Request Forgery (SSRF)**

Secondary:

* **CWE-693 — Protection Mechanism Failure**
* **CWE-441 — Unintended Proxy / Confused Deputy**

---

# Authentication Requirements

**Authentication Required:** None

The demonstrated proof-of-concept used a publicly accessible REST endpoint and required no authentication.

---

# Severity Assessment

## Recommended Severity

**Medium**

The issue is framework-level and becomes exploitable when downstream code forwards user-controlled URLs into the HTTP API without enabling protection.

In real-world deployments, the severity may increase depending on:

* accessible internal services
* cloud infrastructure exposure
* sensitive backend APIs
* plugin attack surface
* available SSRF gadget chains

---

# Why This Matters

The issue is particularly significant because WordPress powers a massive plugin ecosystem where many third-party developers rely on helper functions such as:

* `wp_remote_get()`
* `wp_remote_post()`
* `wp_remote_request()`

without implementing strict outbound request validation.

Because the framework defaults to unsafe behavior, SSRF vulnerabilities become significantly easier to introduce unintentionally.

This creates an ecosystem-wide security risk rather than a single isolated vulnerable endpoint.

---

# Recommendations

## Core-Level Recommendations

WordPress should consider:

* enabling safer outbound request validation by default
* blocking localhost/private IP destinations by default
* restricting cloud metadata endpoints
* enforcing stronger redirect validation
* introducing safer wrapper APIs for user-controlled destinations

---

## Developer Recommendations

Developers should explicitly enable:

```php
'reject_unsafe_urls' => true
```

for all user-controlled URLs.

Additionally:

* implement strict allowlists
* avoid direct user-controlled outbound requests
* restrict internal destinations
* validate schemes and hosts
* avoid dynamic redirect chains

---

# References to Affected Code

## Unsafe Default

```php
'reject_unsafe_urls' => apply_filters(
    'http_request_reject_unsafe_urls',
    false,
    $url
),
```

---

## Conditional Validation

```php
if ( $parsed_args['reject_unsafe_urls'] ) {
    $url = wp_http_validate_url( $url );
}
```

---

## Redirect Validation

```php
$options['hooks']->register(
    'requests.before_redirect',
    array( static::class, 'validate_redirects' )
);
```

---

## Request Dispatch

```php
$requests_response = WpOrg\Requests\Requests::request(
    $url,
    $headers,
    $data,
    $type,
    $options
);
```

---

# Disclosure Notes

This research does not claim that WordPress core exposes a directly exploitable SSRF vulnerability in its default installation.

Instead, the issue demonstrates that the WordPress HTTP API uses an insecure-by-default design that increases the likelihood of SSRF vulnerabilities in downstream code throughout the WordPress ecosystem.

The findings were produced through source code analysis and validated in a controlled lab environment.
