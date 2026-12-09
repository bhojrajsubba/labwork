# Lab 05: Ruby on Rails Dot (`.`) Format Delimiter + Nginx + Cloudflare

## Scenario Overview
This lab demonstrates a real-world **Web Cache Deception (WCD)** vulnerability using a real **Ruby on Rails 7.1** backend behind **Nginx** and **Cloudflare CDN** (operating under **Cloudflare's Default Cache Behavior** — zero custom Cloudflare Cache Rules required).

### Core Parser Discrepancy
1. **Cloudflare (Edge Cache):** By default, Cloudflare decides whether a response is cacheable by inspecting the **file extension at the end of the URL path** (e.g. `.ejs`, `.pptx`, `.avif`, `.woff2`, `.pict`, `.pls`) rather than the response `Content-Type` header. As long as blocking headers (`Set-Cookie`, `Cache-Control: private/no-store`, `Vary: Cookie`, or an incoming `Authorization` header) are absent, Cloudflare caches `200 OK` responses for those extensions for 120 minutes by default.
2. **Nginx Origin (`proxy_pass http://backend_app/;`):** Uses a trailing slash (`/`), which normalizes dot segments (`..` and `%2f`) before forwarding upstream (e.g., `/static/token/..%2F..%2Fprofile.ejs` &rarr; `/profile.ejs`).
3. **Ruby on Rails (`wcd05-app`):** Standard Rails routes (`get "/profile", to: "vault#profile"`) implicitly compile as `/profile(.:format)`, treating `.` as a format delimiter. When the trailing extension is **not** a registered Rails template format in `Mime::SET` (such as `.ejs`, `.pptx`, `.avif`, `.woff2`), Rails ignores the unrecognized format and falls back to rendering `profile.html.erb` with `HTTP 200 OK` and `Content-Type: text/html`.

Because Cloudflare treats `/profile.pptx` or `/static/token/..%2F..%2Fprofile.ejs` as a static asset while Rails executes the authenticated `/profile` route, Dr. Alex Mercer's private vault page and flag get stored in Cloudflare's edge cache and served to unauthenticated attackers.

---

## Engineering Hurdles & How We Solved Them (Full Debugging Chronicle)

Building and validating this lab against a **real live Cloudflare domain** (`labwork.studynp.com`) surfaced seven real-world infrastructure, framework, and CDN nuances. Each hurdle and its exact root-cause fix is documented below.

### Hurdle 1: Why Vanilla Flask Could Not Trigger Default Cloudflare Caching (`404` & `DYNAMIC`)
* **Observation (from Lab 04 experiments):**
  * Requesting `/static/../profile.zip` against Flask returned `HTTP 404 Not Found` and `Cf-Cache-Status: BYPASS` because Flask routes `/profile` strictly and has no `/profile.zip` route.
  * Requesting `/static/../profile` returned `HTTP 200 OK` with `Cf-Cache-Status: DYNAMIC` because Cloudflare's default settings do **not** cache extensionless HTML paths without a custom Cache Rule.
  * Furthermore, Flask emitted `Vary: Cookie` on session reads and `Set-Cookie` when popping `flash()` notices after login.
* **Resolution:** Created **Lab 05** on **Ruby on Rails 7.1**, which natively parses `.ext` as `(.:format)` so unregistered Cloudflare-cached extensions return `200 OK` out of the box without any custom Cloudflare rules.

---

### Hurdle 2: `502 Bad Gateway` on First Boot (`.env` `PORT=8081` Collision in Puma)
* **Symptom:** `wcd05-origin` returned `502 Bad Gateway` immediately after `make up LAB=wcd-05`.
* **Root Cause:**
  * Root `.env` defines `PORT=8081` for the host-level Docker port mapping (`127.0.0.1:8081:80`), and `wcd05-app` loads `env_file: .env`.
  * `config/puma.rb` originally used `port ENV.fetch("PORT", 5000)`, causing Puma inside `wcd05-app` to listen on **`8081`** instead of **`5000`**, while Nginx proxied to `wcd05-app:5000`.
  * Two additional Rails 7.1 container gotchas were also prevented upfront: adding `require "logger"` in `config/boot.rb` (avoids `Logger` load-order crashes with `concurrent-ruby`) and `config.hosts.clear` in `config/application.rb` (prevents Rails DNS rebinding protection from blocking external Cloudflare hostnames with `403`).
* **Fix:** Explicitly bound Puma to `tcp://0.0.0.0:5000` using `APP_PORT` (ignoring host `PORT`) in [puma.rb](file:///c:/Users/DK/Documents/dk/labwork/labs/01-web-cache-deception/wcd-05-rails-format-delimiter/app/config/puma.rb).

---

### Hurdle 3: Rails Default `Cache-Control: max-age=0, private, must-revalidate` (`CF-Cache-Status: BYPASS`)
* **Symptom:** Requests like `GET /static/../profile.avif` returned `200 OK` HTML, yet Cloudflare still returned `Cf-Cache-Status: BYPASS`.
* **Root Causes Discovered:**
  1. Deleting `Rack::ETag` alone wasn't enough — Rails' `ActionDispatch::Http::Cache::Response` still stamps every `200 OK` response with `DEFAULT_CACHE_CONTROL = "max-age=0, private, must-revalidate"`. Cloudflare obeys `private` and `max-age=0` by returning `BYPASS`.
  2. When we tried hiding `Cache-Control` globally in Nginx (`proxy_hide_header Cache-Control;`), even `/static/style.css?url=hehe` stopped caching (`BYPASS`), and artificially setting `Cache-Control: public` on `/profile` wasn't realistic.
* **Fix (Staying Neutral):**
  * Set `config.public_file_server.headers = { "Cache-Control" => "public, max-age=86400" }` in [application.rb](file:///c:/Users/DK/Documents/dk/labwork/labs/01-web-cache-deception/wcd-05-rails-format-delimiter/app/config/application.rb) so `/static/style.css` behaves like a normal static file (`MISS` &rarr; `HIT`).
  * Added a minimal Rack middleware in `MODE=vulnerable` that drops **only** Rails' forced `"max-age=0, private, must-revalidate"` when no explicit header was set, keeping `/profile` and `/profile.ejs` neutral with no `Cache-Control` header at all.
  * Removed `proxy_hide_header Cache-Control;` from [nginx.vulnerable.conf](file:///c:/Users/DK/Documents/dk/labwork/labs/01-web-cache-deception/wcd-05-rails-format-delimiter/origin/nginx.vulnerable.conf) so origin cache headers flow untouched.

---

### Hurdle 4: Rails Emitting `Set-Cookie: _novavault_session=...` on Every `GET` (`CF-Cache-Status: BYPASS`)
* **Symptom:** Even with `Cache-Control` neutral and `Vary` stripped, `GET /static/../profile.ejs` still returned `Cf-Cache-Status: BYPASS` because the response included `Set-Cookie: _novavault_session=...`.
* **Root Cause:** `config.load_defaults 7.1` enables `ActionDispatch::Flash` and `ActionDispatch::Session::CookieStore`. On `GET` requests where `session[:user]` is read, flash sweeping / session re-encryption with a random IV causes Rails to write a fresh `Set-Cookie` header back to the client, instructing Cloudflare to bypass cache.
* **Fix:**
  * Removed `ActionDispatch::Flash` middleware in `MODE=vulnerable` inside [application.rb](file:///c:/Users/DK/Documents/dk/labwork/labs/01-web-cache-deception/wcd-05-rails-format-delimiter/app/config/application.rb), omitted `flash` notices on login redirect, and set `request.session_options[:skip] = true` inside `VaultController#profile` ([vault_controller.rb](file:///c:/Users/DK/Documents/dk/labwork/labs/01-web-cache-deception/wcd-05-rails-format-delimiter/app/app/controllers/vault_controller.rb)).
  * Separated `location = /login` and `location = /logout` (preserving `Set-Cookie` for authentication) from `location /` (`proxy_hide_header Set-Cookie; proxy_hide_header Vary;`) in [nginx.vulnerable.conf](file:///c:/Users/DK/Documents/dk/labwork/labs/01-web-cache-deception/wcd-05-rails-format-delimiter/origin/nginx.vulnerable.conf).

---

### Hurdle 5: Registered vs. Unregistered Rails Formats (`.js` vs. `.ejs` / `.pptx` / `.avif`)
* **Discovery:**
  * Requesting `/static/../profile.js` returned `200 OK`, **but rendered without the `<html>` layout** (`<div class="row ...">` fragment only) because `:js` is a registered MIME format in Rails (`Mime[:js]`), which skips the HTML layout wrapper.
  * By contrast, extensions **unregistered** in Rails 7.1's `Mime::SET` that remain on Cloudflare's Default Cache list — such as **`.ejs`**, **`.pptx`**, **`.pict`**, **`.pls`**, **`.woff2`**, and **`.avif`** — fall back cleanly to full `:html` rendering with layout intact (`4,766` bytes).

---

### Hurdle 6: HTTP Basic Auth (`Authorization: Basic ...`) Triggering `CF-Cache-Status: BYPASS`
* **Symptom:** Even after eliminating `Set-Cookie`, `Vary: Cookie`, and `Cache-Control: private`, requests from a browser/Burp still received `CF-Cache-Status: BYPASS` on neutral paths like `/static/../profile.js`, while `/static/style.css?url=hehe` returned `HIT`.
* **Root Cause:** The VPS reverse proxy protecting `labwork.studynp.com` required HTTP Basic Auth, causing every browser/Burp request to carry an **`Authorization: Basic ...`** header. Per Cloudflare's caching rules, whenever an incoming request contains an `Authorization` header (with Origin Cache Control enabled), Cloudflare **bypasses the cache** unless the origin explicitly responds with `Cache-Control: public` (which `/static/style.css` did, while neutral `/profile.js` did not).
* **Fix:** Temporarily disabled HTTP Basic Auth in front of the lab (and cleared cached Basic Auth credentials using Incognito / clean `curl`). Immediately, `/profile.ejs` and `/profile.pptx` switched from `BYPASS` to `MISS` / `HIT`.

---

### Hurdle 7: Cloudflare Anycast PoP Isolation (`-BOM` vs. `-KTM`), Intra-PoP Shards, and Client `..` Normalization
* **Observation:**
  1. **Cross-Location PoP Split (`-BOM` vs. `-KTM`):** Running the bot on the VPS cached `/profile.pptx` in Cloudflare's **Mumbai (`-BOM`)** datacenter (`MISS` &rarr; `HIT` confirmed in bot logs). Anonymous `curl` from the VPS (`-BOM`) also returned `cf-cache-status: HIT` (`age: 299`). However, testing from a local ISP in Nepal hit **Kathmandu (`-KTM`)**, which has an isolated cache on Cloudflare Free and therefore returned `MISS` / `302` (`login`).
  2. **Intra-PoP Sharding:** Even within `-BOM`, consecutive requests (`...9905-BOM` &rarr; `...3ece-BOM` &rarr; `...f321-BOM`) occasionally hit different edge cache shards (`HIT` &rarr; `MISS` &rarr; `HIT`) before all shards warmed up.
  3. **Client-Side `..` Normalization:** Submitting `/static/test5/../../profile.ejs` from a browser or normal `curl` collapses `test5/../../` locally before leaving the client, requesting `/profile.ejs` instead of `/static/test5/../../profile.ejs` — unlike `bot.py` which uses raw `http.client` to preserve literal `..` and `%2F`.
* **Solutions:**
  * **Enable Smart Tiered Cache (Recommended in Cloudflare):** Under **Caching &rarr; Tiered Cache**, enable **Smart Tiered Cache Topology** (free on all Cloudflare plans). This places a shared upper-tier cache near your origin (`-BOM`), so requests from `-KTM` pull the poisoned response cached by the VPS bot in `-BOM`.
  * **Use Same-PoP Testing or `%2F` Encoded Traversal:** Testing from the same PoP region (`-BOM`) or using `/static/<token>/..%2F..%2Fprofile.ejs` (or `curl --path-as-is` for literal `..`) guarantees both bot and attacker hit the exact same cache key.

---

## Exploitation Guide

### Option 1: Automated Exploit Verification
Run locally against Origin Nginx + Rails:
```bash
make up LAB=wcd-05
make test LAB=wcd-05
```

Run end-to-end against your Cloudflare-fronted domain:
```bash
python labs/01-web-cache-deception/wcd-05-rails-format-delimiter/exploit.py --url https://labwork.studynp.com
```

### Option 2: Manual Exploitation Steps

1. **Verify Dynamic Baseline Is Not Cached:**
   Request `/profile` while signed in &rarr; observe `Cf-Cache-Status: DYNAMIC`.
2. **Prime Cloudflare via the Victim Bot (`/report`):**
   Use a **fresh** path you have not visited yourself (e.g., `/profile.pptx` or `/static/audit99/..%2F..%2Fprofile.ejs`):
   ```bash
   curl -s -X POST "https://labwork.studynp.com/report" \
     -d "url=https://labwork.studynp.com/static/audit99/..%2F..%2Fprofile.ejs"
   ```
   The Audit Bot logs in as Dr. Alex Mercer (`victim`) and visits the link, prompting Cloudflare to cache the authenticated `200 OK` HTML response.
3. **Retrieve the Cached Victim Profile Unauthenticated:**
   ```bash
   curl -i "https://labwork.studynp.com/static/audit99/..%2F..%2Fprofile.ejs"
   ```
   *(If Smart Tiered Cache is disabled and you are querying from a different PoP than the VPS, run from the VPS PoP or enable Smart Tiered Cache in Cloudflare.)*
   Observe **`Cf-Cache-Status: HIT`** and Dr. Alex Mercer's flag:
   ```text
   FLAG{wcd_r41ls_d0t_f0rm4t_d3l1m1t3r_c4ch3}
   ```

---

## Remediation (`MODE=secure`)

Switch `.env` to `MODE=secure` and rebuild (`make down LAB=wcd-05 && make up LAB=wcd-05`):

1. **Disable Implicit Format Matching in Rails ([routes.rb](file:///c:/Users/DK/Documents/dk/labwork/labs/01-web-cache-deception/wcd-05-rails-format-delimiter/app/config/routes.rb)):**
   ```ruby
   get "/profile", to: "vault#profile", format: false
   ```
   Requests like `/profile.ejs` or `/profile.pptx` now return **`404 Not Found`**.
2. **Enforce Strict `Cache-Control` Headers ([vault_controller.rb](file:///c:/Users/DK/Documents/dk/labwork/labs/01-web-cache-deception/wcd-05-rails-format-delimiter/app/app/controllers/vault_controller.rb)):**
   ```ruby
   response.headers["Cache-Control"] = "no-store, no-cache, private, must-revalidate"
   response.headers["Pragma"] = "no-cache"
   response.headers["Expires"] = "0"
   ```
   Cloudflare obeys `no-store` / `private` and never caches sensitive responses.
3. **Harden Origin Nginx ([nginx.secure.conf](file:///c:/Users/DK/Documents/dk/labwork/labs/01-web-cache-deception/wcd-05-rails-format-delimiter/origin/nginx.secure.conf)):**
   Removes the trailing slash from `proxy_pass http://backend_app;` (disabling URI normalization rewrites) and rejects `..` / `%2f` traversal sequences with `400 Bad Request`.
