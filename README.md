<h1>🔍 Jsonkeydump</h1>
<p><strong>Jsonkeydump</strong> is a Go-based web vulnerability scanner that extracts parameter names from HTML/JS content and tests them against <strong>12 vulnerability classes</strong> with built-in anti-false-positive logic. Perfect for pentesters, bug hunters, and security researchers.</p>

<hr>

<h2>🚀 Features</h2>
<ul>
  <li><strong>12 vulnerability scanners</strong> with real PoC validation and anti-FP</li>
  <li><strong>Cluster bomb injection</strong>: tests up to 70 parameters simultaneously per request</li>
  <li><strong>DOM parameter mining</strong>: extracts params from JSON keys, HTML inputs, JS vars, query strings</li>
  <li>Multithreaded processing (configurable workers)</li>
  <li>Rate limiting support</li>
  <li>Custom headers and proxy support</li>
  <li>PoC-only mode (<code>-s</code>) to suppress "Not Vulnerable" output</li>
</ul>

<hr>

<h2>🎯 Vulnerability Classes</h2>
<table>
  <thead>
    <tr><th>#</th><th>Type</th><th>Detection Method</th><th>Anti-FP</th></tr>
  </thead>
  <tbody>
    <tr><td>1</td><td><strong>XSS Reflected</strong></td><td>Payload reflection in HTML body</td><td>Context verification</td></tr>
    <tr><td>2</td><td><strong>XSS Script</strong></td><td>Script tag injection</td><td>Content-type check</td></tr>
    <tr><td>3</td><td><strong>CRLF Injection</strong></td><td>Header injection via %0d%0a</td><td>Line-by-line header validation (own header line, not substring)</td></tr>
    <tr><td>4</td><td><strong>Open Redirect</strong></td><td>Redirect sink detection (location.href, router.push, etc.)</td><td>Variable-to-sink flow analysis</td></tr>
    <tr><td>5</td><td><strong>Link Manipulation</strong></td><td>Payload in href/src/action attributes</td><td>Baseline comparison + Inertia/Next.js/Nuxt FP filter</td></tr>
    <tr><td>6</td><td><strong>SSTI</strong></td><td>Template expression <code>{{7*7}}</code> → <code>49</code></td><td>Exact computed value match</td></tr>
    <tr><td>7</td><td><strong>Path Traversal</strong></td><td>LFI via <code>../../etc/passwd</code></td><td>Pattern match for <code>root:x:0:0</code></td></tr>
    <tr><td>8</td><td><strong>SQL Injection</strong></td><td>Differential: <code>'</code>=500, <code>"</code>≠500, normal≠500</td><td>Both quotes 500 = generic validation, skip. SQL error pattern detection</td></tr>
    <tr><td>9</td><td><strong>Command Injection</strong></td><td><code>id</code> output detection (<code>uid=N(user)</code>)</td><td>Baseline check: skip if uid= in clean response</td></tr>
    <tr><td>10</td><td><strong>NoSQL Injection</strong></td><td>MongoDB <code>[$ne]</code>/<code>[$gt]</code> operator size differential</td><td>Random bracket param check eliminates generic expansion</td></tr>
    <tr><td>11</td><td><strong>Prototype Pollution</strong></td><td><code>__proto__[x]=marker</code> + constructor chain</td><td>Baseline comparison + input reflection filter + crash detection</td></tr>
    <tr><td>12</td><td><strong>XXE</strong></td><td>POST XML entity expansion + GET XInclude</td><td>XML parser engagement detection + file content validation</td></tr>
  </tbody>
</table>

<hr>

<h2>⚙️ Installation</h2>

<h4>Via Go install</h4>
<pre><code>go install github.com/erickfernandox/jsonkeydump@latest</code></pre>

<h4>Or clone and build</h4>
<pre><code>git clone https://github.com/erickfernandox/jsonkeydump.git
cd jsonkeydump
go build -o jsonkeydump .</code></pre>

<hr>

<h2>💡 Usage</h2>
<pre><code>cat urls.txt | jsonkeydump [flags]</code></pre>

<h3>Flags</h3>
<table>
  <thead>
    <tr><th>Flag</th><th>Description</th><th>Default</th></tr>
  </thead>
  <tbody>
    <tr><td><code>-t</code></td><td>Concurrent threads</td><td><code>15</code></td></tr>
    <tr><td><code>-vulns</code></td><td>Comma-separated vuln types to test</td><td><code>1,2,3,4,5,6,7,8,9,10,11,12</code></td></tr>
    <tr><td><code>-s</code></td><td>PoC-only mode (hide "Not Vulnerable")</td><td><code>false</code></td></tr>
    <tr><td><code>-p</code></td><td>Custom payload</td><td><code>FUZZ</code></td></tr>
    <tr><td><code>-mode</code></td><td>Extraction mode (0=all, 1=JSON, 2=name, 3=id, 4=query, 5=JS)</td><td><code>0</code></td></tr>
    <tr><td><code>-params</code></td><td>Max parameters per endpoint (0=all)</td><td><code>70</code></td></tr>
    <tr><td><code>-timeout</code></td><td>HTTP timeout in seconds</td><td><code>8</code></td></tr>
    <tr><td><code>-rps</code></td><td>Rate limit (requests/sec, 0=unlimited)</td><td><code>0</code></td></tr>
    <tr><td><code>-proxy</code></td><td>HTTP proxy (e.g. <code>http://127.0.0.1:8080</code>)</td><td>none</td></tr>
    <tr><td><code>-H</code></td><td>Extra header (repeatable)</td><td>none</td></tr>
    <tr><td><code>-ua</code></td><td>User-Agent string</td><td><code>efx-scanner/3.0</code></td></tr>
    <tr><td><code>-fuzz-params</code></td><td>Custom params to inject (comma-separated)</td><td>none</td></tr>
    <tr><td><code>-max-idle</code></td><td>Max idle connections</td><td><code>100</code></td></tr>
  </tbody>
</table>

<hr>

<h2>📌 Examples</h2>

<h4>Full scan with all 12 vuln types</h4>
<pre><code>cat urls.txt | jsonkeydump -s -t 20</code></pre>

<h4>SQLi-only scan</h4>
<pre><code>cat urls.txt | jsonkeydump -vulns "8" -s -t 30</code></pre>

<h4>XSS + SSTI + Command Injection</h4>
<pre><code>cat urls.txt | jsonkeydump -vulns "1,2,6,9" -s</code></pre>

<h4>With custom parameters</h4>
<pre><code>cat urls.txt | jsonkeydump -fuzz-params "id,user,email,token,page" -s</code></pre>

<h4>Through proxy (Burp/Caido)</h4>
<pre><code>cat urls.txt | jsonkeydump -proxy "http://127.0.0.1:8080" -s</code></pre>

<h4>Pipeline with recon tools</h4>
<pre><code>katana -u https://target.com -silent | jsonkeydump -s -t 20
echo "https://target.com" | jsonkeydump -vulns "8,9,10" -s</code></pre>

<hr>

<h2>🧠 Detection Logic</h2>

<h3>SQLi (vuln 8) — Differential Method</h3>
<p>Three requests per parameter:</p>
<ol>
  <li><code>?param=normalvalue</code> → expects NOT 500</li>
  <li><code>?param=%27</code> (single quote) → expects 500</li>
  <li><code>?param=%22</code> (double quote) → expects NOT 500</li>
</ol>
<p>Only flags when single quote uniquely causes 500. Also detects SQL error patterns (MySQL, PostgreSQL, MSSQL, Oracle, SQLite, Hibernate).</p>

<h3>Command Injection (vuln 9)</h3>
<p>11 payloads (<code>;id</code>, <code>|id</code>, <code>$(id)</code>, <code>`id`</code>, etc.). Detects <code>uid=N(username)</code> pattern. Anti-FP: verifies pattern absent in clean baseline response.</p>

<h3>NoSQLi (vuln 10)</h3>
<p>Injects MongoDB operators <code>param[$ne]</code> and <code>param[$gt]</code>. If response grows by &gt;500 bytes vs normal, data is leaking. Random bracket param eliminates generic expansion FP.</p>

<h3>Prototype Pollution (vuln 11)</h3>
<p>Tests <code>__proto__[polluted]</code> and <code>constructor[prototype][polluted]</code> with unique marker. Compares against baseline — only flags if marker appears where it wasn't before. Also detects server crash (500) from prototype manipulation.</p>

<h3>XXE (vuln 12)</h3>
<p>POST requests with <code>Content-Type: application/xml</code> containing entity declarations. Tests <code>file:///etc/passwd</code>, internal entities, and XInclude via GET parameters. Detects XML parser engagement even when entity expansion is blocked.</p>

<hr>

<h2>🔍 Parameter Extraction Modes</h2>
<table>
  <thead>
    <tr><th>Mode</th><th>Source</th><th>Example</th></tr>
  </thead>
  <tbody>
    <tr><td><code>0</code></td><td>All combined (default)</td><td>JSON + HTML + query + JS</td></tr>
    <tr><td><code>1</code></td><td>JSON/JS object keys</td><td><code>"redirect": "value"</code></td></tr>
    <tr><td><code>2</code></td><td>HTML input name attributes</td><td><code>&lt;input name="returnUrl"&gt;</code></td></tr>
    <tr><td><code>3</code></td><td>HTML id attributes</td><td><code>&lt;div id="target"&gt;</code></td></tr>
    <tr><td><code>4</code></td><td>URL query parameters</td><td><code>?next=value&amp;page=1</code></td></tr>
    <tr><td><code>5</code></td><td>JS variable assignments</td><td><code>var target = value</code></td></tr>
  </tbody>
</table>

<hr>

<h2>📌 Notes</h2>
<ul>
  <li>TLS certificate validation is <strong>disabled</strong> for scanning hosts with self-signed certs</li>
  <li>Invalid URLs and HTTP errors are automatically skipped</li>
  <li>Input via <strong>stdin</strong> only (pipe URLs from tools like katana, gau, waybackurls)</li>
  <li>CRLF detection validates injected header appears as its <strong>own response header line</strong>, not a substring</li>
  <li>Link Manipulation filters Inertia.js, Next.js, and Nuxt.js URL self-reference patterns</li>
  <li>SQLi requires <strong>differential confirmation</strong> (single quote 500, double quote non-500)</li>
</ul>

<hr>

<h2>🛡️ Disclaimer</h2>
<p>This tool is intended for <strong>educational and authorized professional use only</strong>. Always obtain explicit permission before testing any system. Unauthorized use may violate applicable laws.</p>

<hr>

<h2>👨‍💻 Author</h2>
<p>Developed by <strong>erickfernandox</strong>.</p>
