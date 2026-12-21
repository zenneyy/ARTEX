# Cross-Language Variant Taint Patterns

Use these exact source -> sink signatures with `cpg_scan_taint_paths`, `cpg_find_interprocedural_taint`, `sast_scan`, and `Grep`:

| Language | Tainted Sources | High-Risk Sinks & Missing Check Signals |
|---|---|---|
| **Java / Kotlin / JSP** | `@RequestParam`, `@PathVariable`, `@RequestHeader`, `ParamUtil.getString`, `request.getParameter`, Intent extras | Unescaped `<%= ... %>` (missing `HtmlUtil.escape`), `ObjectInputStream.readObject`, `XMLDecoder`, JDBC `+`, `ProcessBuilder`, `DocumentBuilderFactory` without disallow-doctype-decl, SpEL `parseExpression` |
| **Go** | `r.URL.Query()`, `r.Header`, `r.Body`, `gin.Context.Param` | `template.HTML(...)` wrapping user input, `filepath.Join` without `filepath.Rel` / `".."` check after clean, `exec.Command("sh", "-c", ...)`, SQL `fmt.Sprintf`, SSRF `http.Client` without custom `DialContext` IP check |
| **Node.js / TypeScript** | `req.query`, `req.params`, `req.body`, `req.headers`, `window.location`, `postMessage` | Recursive `merge(dst, src)` / bracket assignment `obj[a][b]=c` without blocking `__proto__`/`constructor`/`prototype`, `child_process.exec`, `eval`/`new Function`, `res.redirect(req.query.next)` |
| **Python** | `request.args`, `request.json`, `request.form`, `yaml.load` | `jinja2.Template(user_str)`, `pickle.loads`, `yaml.load(..., Loader=Loader)`, `subprocess.run(..., shell=True)`, f-string SQL `cursor.execute`, `open(os.path.join(base, user))` (`os.path.join` discards `base` if `user` starts with `/`!) |
| **PHP** | `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `php://input` | `unserialize()`, file ops (`file_exists`, `fopen`, `getimagesize`) accepting `phar://`, `include`/`require` LFI/RFI, loose comparison `==` type juggling, `extract($_REQUEST)` |
| **C# / .NET** | `[FromQuery]`, `[FromBody]`, `Request.QueryString`, ASPX `<%= %>` | `BinaryFormatter`, `JsonSerializerSettings { TypeNameHandling = All/Auto }`, `Path.Combine` root reset (`Path.Combine("/app", "/etc/passwd")` -> `"/etc/passwd"`!), `Process.Start`, SQL `+`, missing `[Authorize]` / `besitzerId` ownership check in `Put*`/`Delete*` handlers |
| **C / C++** | `recv`, `read`, `getenv`, argv, protobuf/ASN.1 length | Unbounded `memcpy`/`strcpy`, integer overflow in `malloc(count * size)`, UAF after callback/error path, TOCTOU `access()` -> `open()` |
