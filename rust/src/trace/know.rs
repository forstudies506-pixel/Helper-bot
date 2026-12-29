//! What the tracer knows: where visitor input comes in, where it does harm, and what makes it harmless.
use super::ir::Lang;

macro_rules! re { ($p:expr) => {{ static R: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new(); R.get_or_init(|| regex::Regex::new($p).expect($p)) }}; }
pub(crate) use re;

pub const SQL: u16 = 1;
pub const CMD: u16 = 2;
pub const CODE: u16 = 4;
pub const PATH: u16 = 8;
pub const HTML: u16 = 16;
pub const URL: u16 = 32;
pub const REDIR: u16 = 64;
pub const LDAP: u16 = 128;
pub const XPATH: u16 = 256;
pub const TPL: u16 = 512;
pub const NOSQL: u16 = 1024;
pub const DESER: u16 = 2048;
/// Escaped for SQL, which only helps between quotes.
pub const QUOTED: u16 = 4096;
/// Went through a check we can't judge.
pub const DOUBT: u16 = 8192;
/// The type of an uploaded file was checked.
pub const UPLOAD: u16 = 16384;
pub const ALL: u16 = 0xffff & !DOUBT;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub enum Bad { Sql, Cmd, Code, Path, Include, Html, Url, Redirect, Load, Nosql, Ldap, Xpath, Template, Regex, Fields, Xml, Upload }

pub struct About { pub bit: u16, pub id: &'static str, pub severity: &'static str, pub cwe: &'static str, pub owasp: &'static str, pub title: &'static str, pub explain: &'static str, pub fix: &'static str, pub does: &'static str }

impl Bad {
    pub fn about(self) -> About {
        let a = |bit, id, severity, cwe, owasp, title, explain, fix, does| About { bit, id, severity, cwe, owasp, title, explain, fix, does };
        const INJ: &str = "A03 Injection";
        match self {
            Bad::Sql => a(SQL, "SQLI", "critical", "CWE-89", INJ, "SQL injection: visitor input joined into a query", "Text from the visitor becomes part of the SQL itself, so it can change what the query does: read other rows, or skip a login.", "Keep the SQL text fixed, put a placeholder where the value goes, and pass the value separately.", "becomes part of a database query"),
            Bad::Cmd => a(CMD, "CMDI", "critical", "CWE-78", INJ, "Command injection: visitor input in a system command", "The visitor's text is part of a command. Adding ; or && runs anything else they like on the server.", "Run the program directly with a list of arguments and no shell, and accept only values from a fixed list.", "is run as a system command"),
            Bad::Code => a(CODE, "CODE", "critical", "CWE-95", INJ, "Visitor input run as code", "The visitor can run any code on the server or in the page.", "Remove eval and similar calls. Read data with a parser, or look names up in a fixed list.", "is run as code"),
            Bad::Path => a(PATH, "PATH", "high", "CWE-22", "A01 Broken Access Control", "Path traversal: the visitor chooses which file is opened", "A path like ../../.env reaches files outside the folder you meant.", "Keep only the file name, or check that the full path still starts with your folder.", "decides which file is opened"),
            Bad::Include => a(PATH, "LFI", "critical", "CWE-98", INJ, "The visitor chooses which file is included", "A path like ../../etc/passwd shows any file on the server, and an uploaded one runs as code.", "Look the page name up in a fixed list of allowed files.", "decides which file is included"),
            Bad::Html => a(HTML, "XSS", "high", "CWE-79", INJ, "Cross-site scripting: visitor input put in the page unescaped", "A link can carry a script that runs in the victim's browser and takes over their session.", "Escape the value before it goes into the page, or show it through a template that escapes by default.", "is put in the page as HTML"),
            Bad::Url => a(URL, "SSRF", "high", "CWE-918", "A10 Server-Side Request Forgery", "The visitor chooses which address the server calls", "Someone can point your server at addresses only it can reach, such as cloud settings or an internal admin page.", "Accept only addresses from a fixed list of hosts.", "decides which address the server calls"),
            Bad::Redirect => a(REDIR, "REDIRECT", "medium", "CWE-601", "A01 Broken Access Control", "Redirect to an address the visitor supplies", "A link to your site can send people to a fake login page.", "Redirect only to paths on your own site, chosen from a list.", "decides where people are sent"),
            Bad::Load => a(DESER, "DESERIAL", "critical", "CWE-502", "A08 Software and Data Integrity Failures", "Visitor input turned into objects", "A crafted value can create objects that run code while it is being read.", "Use JSON, or a safe loader that only makes plain values.", "is turned into objects"),
            Bad::Nosql => a(NOSQL, "NOSQL", "high", "CWE-943", INJ, "NoSQL injection: the visitor can send a query instead of text", "A visitor can send {\"$ne\": null} where you expect text, which matches every record and can skip a login.", "Turn the value into text first, for example String(value), or check its type.", "goes straight into a database filter"),
            Bad::Ldap => a(LDAP, "LDAP", "high", "CWE-90", INJ, "LDAP injection: visitor input in a directory search", "Characters like * and ) change the search, so a visitor can match other people's accounts.", "Escape the value for LDAP filters before using it.", "becomes part of a directory search"),
            Bad::Xpath => a(XPATH, "XPATH", "high", "CWE-643", INJ, "XPath injection: visitor input in an XML search", "The visitor can change the search and read other parts of the document.", "Pass the value as an XPath variable instead of joining it in.", "becomes part of an XML search"),
            Bad::Template => a(TPL, "SSTI", "critical", "CWE-1336", INJ, "Template injection: visitor input used as the template", "Template languages can run code. {{7*7}} is harmless; the next thing a visitor tries is not.", "Keep the template fixed and pass the value in as data.", "is used as a page template"),
            Bad::Regex => a(CODE, "REDOS", "low", "CWE-1333", "A04 Insecure Design", "The visitor supplies a search pattern", "Some patterns take minutes to run and freeze the server.", "Escape the value, or search for it as plain text.", "is used as a search pattern"),
            Bad::Xml => a(DESER, "XXE", "high", "CWE-611", "A05 Security Misconfiguration", "Visitor's XML read by a parser that follows outside links", "A crafted XML file can make the server read its own files or call internal addresses.", "Use a parser that ignores external entities.", "is read as XML"),
            Bad::Upload => a(UPLOAD, "UPLOAD", "high", "CWE-434", "A04 Insecure Design", "The visitor chooses the name of the uploaded file", "Someone can upload a script, such as shell.php, and then open its address to run it on your server.", "Give the file a random name, allow only a short list of file types, and store uploads outside the web folder.", "names the file that is saved"),
            Bad::Fields => a(NOSQL, "MASS", "medium", "CWE-915", "A01 Broken Access Control", "Every submitted field is saved", "A visitor can set fields the form never showed, such as isAdmin.", "Copy only the fields you expect.", "is saved with every field it came with"),
        }
    }
    pub fn from_cwe(cwe: &str) -> Option<Bad> {
        Some(match cwe { "CWE-89" => Bad::Sql, "CWE-78" => Bad::Cmd, "CWE-95" => Bad::Code, "CWE-22" => Bad::Path, "CWE-98" => Bad::Include, "CWE-79" => Bad::Html, "CWE-918" => Bad::Url, "CWE-601" => Bad::Redirect, "CWE-502" => Bad::Load, "CWE-943" => Bad::Nosql, "CWE-90" => Bad::Ldap, "CWE-643" => Bad::Xpath, "CWE-1336" => Bad::Template, _ => return None })
    }
}

pub fn prefix(l: Lang) -> &'static str { match l { Lang::Js => "JS", Lang::Py => "PY", Lang::Php => "PHP", Lang::Java => "JAVA", Lang::Ruby => "RB", Lang::Go => "GO", Lang::Cs => "CS" } }

/// Visitor input read here? Gives whether it is the whole form or body, and whether it reached a server.
pub fn source(l: Lang, p: &str) -> Option<(bool, bool)> {
    let web = |m: bool, whole: bool| if m { Some((whole, true)) } else { None };
    match l {
        Lang::Js => {
            if re!(r"^(?:this\.|window\.|document\.|self\.|top\.)*location\.(search|hash|href|pathname)$|^(window\.)?document\.(URL|documentURI|referrer|baseURI)$|^window\.name$").is_match(p) { return Some((false, false)); }
            if p == "event.body" { return Some((true, true)); }
            web(re!(r"^(?:this\.)?(?:_?req|request|ctx|context|c|ctx\.req|ctx\.request|context\.req|context\.request|c\.req|event\.request)\.(query|params|body|headers|cookies|signedCookies|originalUrl|files|file|hostname|queryStringParameters|pathParameters|multiValueQueryStringParameters|rawBody|nextUrl|payload)$|^_?req(uest)?\.(url|path|host)$|^ctx\.(url|originalUrl|querystring)$|^event\.(queryStringParameters|pathParameters|multiValueQueryStringParameters|rawPath|rawQueryString)$|^_?req(uest)?\.(param|header|get|json|text|formData|input|all|only|qs)\(\)$|^c\.req\.(param|query|json|text|parseBody|header|valid)\(\)$").is_match(p) && !re!(r"^(c|context)\.(params|url|body|file|files|headers|cookies|query)$|^ctx\.body$").is_match(p), p.ends_with(".body") || p.ends_with(".query"))
        }
        Lang::Py => web(re!(r"^(?:flask\.|self\.|bottle\.)?(?:_?req|request)\.(args|form|values|json|data|cookies|headers|files|view_args|query_string|url|full_path|referrer|environ|GET|POST|COOKIES|META|body|FILES|REQUEST|query_params|query|match_info|path_params|params|forms|arguments|rel_url|uri)$|^(?:flask\.|self\.)?request\.(get_json|get_data|post|json|form|body|text|read|input|stream)\(\)$|^self\.get_(query_|body_)?(arguments?|cookie)\(\)$").is_match(p), false),
        Lang::Php => web(re!(r"^_(GET|POST|REQUEST|COOKIE|FILES)$|^_SERVER\.(HTTP_\w+|REQUEST_URI|QUERY_STRING|PHP_SELF|PATH_INFO|PHP_AUTH_\w+|argv)$|^HTTP_(GET|POST|RAW_POST)_(VARS|DATA)$|^(this\.)?request\.(input|get|query|post|all|cookie|header|json|file|getParsedBody|getQueryParams|getQueryParam|getParam|getParams|getParsedBodyParam|getAttribute|getCookieParams|getUploadedFiles|getHeaderLine|only|except|route|getContent|getVar|getPost|getGet|string|str|collect)\(\)$|^request\(\)$|^(request|this\.request)\.(query|request|headers|cookies|files|attributes)\.(get|all)\(\)$|^(Request|Input)\.(get|input|all|query|post|cookie|header|only)\(\)$|^this\.input\.(post|get|cookie|get_post|server)\(\)$|^get_query_var\(\)$").is_match(p), p.ends_with(".all()") || p == "_POST" || p == "_REQUEST"),
        Lang::Java => web(re!(r"^(?:this\.)?(?:\w*[rR]eq(?:uest)?|\w*Request)\.get(Parameter|ParameterValues|ParameterMap|ParameterNames|Header|Headers|HeaderNames|Cookies|QueryString|InputStream|Reader|RequestURI|RequestURL|PathInfo|Parts?|ServletPath|QueryParams|RemoteUser)\(\)$|^(ctx|context|exchange)\.(queryParam|pathParam|formParam|header|cookie|body)\(\)$").is_match(p), false),
        Lang::Go => web(re!(r"^request\.(QueryStringParameters|PathParameters|Headers|Body)$|^(?:r|req|request|c\.Request|ctx\.Request|c\.Request\(\))\.(URL\.Query\(\)|URL\.Path|URL\.RawQuery|URL\.String\(\)|FormValue\(\)|PostFormValue\(\)|PathValue\(\)|Form|PostForm|Header|Body|Cookie\(\)|MultipartForm|Referer\(\)|UserAgent\(\)|RequestURI|Host)$|^(?:c|ctx|context)\.(Query|Param|PostForm|DefaultQuery|DefaultPostForm|GetHeader|Cookie|FormValue|QueryParam|QueryParams|Params|Body|GetRawData|QueryArray|QueryMap|FormFile|PostFormArray|GetQuery|GetPostForm|BodyRaw)\(\)$|^mux\.Vars\(\)$|^chi\.URLParam\(\)$").is_match(p), false),
        Lang::Ruby => web(re!(r"^(params|cookies)$|^request\.(headers|env|query_string|body|url|path|fullpath|referer|referrer|user_agent|params|cookies|raw_post|original_url|GET|POST|query_parameters|request_parameters)$|^request\.(headers|env|query_string|body|url|path|fullpath|referer|params|cookies|raw_post|query_parameters)\(\)$").is_match(p), p == "params"),
        Lang::Cs => web(re!(r"^(?:this\.)?(?:(?:Http)?[cC]ontext\.(?:Current\.)?)?(?:_?[rR]equest|req)\.(Query|Form|Headers|Cookies|Params|QueryString|Body|RawUrl|Url|Path|Files|InputStream|ServerVariables|UserAgent|UrlReferrer|RouteValues|PathInfo)$|^(?:this\.)?(?:(?:Http)?[cC]ontext\.(?:Current\.)?)?Request\.(ReadFormAsync|ReadFromJsonAsync)\(\)$|^Request\.\w*\[\]$|^RouteData\.Values$").is_match(p) , false),
    }
}

/// Their own address, or the page they came from. Going there again is harmless.
pub fn own_address(p: &str) -> bool { re!(r"(?i)^(window\.|document\.|self\.)*(location\.(href|pathname)|URL|documentURI|baseURI|referrer)$|\.(referr?er|HTTP_REFERER|REQUEST_URI|PHP_SELF|fullpath|original_url|RawUrl|originalUrl)(\(\))?$").is_match(p) }

/// A result that can't carry an attack: a number, a yes or no, a hash.
pub fn harmless(name: &str) -> bool {
    re!(r"^(parseInt|parseFloat|Number|BigInt|Boolean|intval|floatval|boolval|abs|int|float|bool|len|length|count|sizeof|strlen|mb_strlen|size|Length|Count|indexOf|lastIndexOf|IndexOf|index|find_index|ord|chr|hash|md5|sha1|sha256|sha512|crc32|hexdigest|digest|hex_digest|password_hash|password_verify|hash_hmac|bcrypt|hashSync|compare|compareSync|check_password_hash|generate_password_hash|uuid4|to_i|to_f|to_d|Integer|Float|Atoi|ParseInt|ParseFloat|ParseBool|ParseUint|Itoa|Parse|TryParse|ToInt32|ToInt64|ToDouble|ToBoolean|ToDecimal|parseLong|parseDouble|parseBoolean|intValue|longValue|fromString|UUID|ObjectId|ObjectID|isNaN|isInteger|isArray|includes|startsWith|endsWith|startswith|endswith|contains|Contains|ContainsKey|containsKey|StartsWith|EndsWith|HasPrefix|HasSuffix|start_with\?|end_with\?|include\?|empty\?|nil\?|blank\?|present\?|key\?|is_\w+|isset|empty|in_array|array_key_exists|test|matches|equals|equalsIgnoreCase|Equals|isEmpty|isdigit|isalpha|isalnum|isnumeric|hasOwnProperty|has|strcmp|strcasecmp|strpos|stripos|strcspn|preg_match|ctype_\w+|getTime|time|now|hashCode|fullmatch|round|floor|ceil|max|min|Compile|MustCompile|exists|isfile|isdir|file_exists|is_file|is_dir|checkdate|strtotime|mktime|ip2long|isin|issubset|charCodeAt|codePointAt|typeof|instanceof|isInt|isUUID|isNumeric|isAlphanumeric|isEmail|getsize|stat|crypt|pbkdf2\w*|scrypt\w*|createHmac|random_int|rand|toLocaleDateString|toLocaleTimeString|toISOString|toDateString|toTimeString|toUTCString|toGMTString|toFixed|toPrecision|toExponential|valueOfDate|getTimezoneOffset|get(UTC)?(Date|Day|Month|FullYear|Year|Hours|Minutes|Seconds|Milliseconds)|getBoundingClientRect)$").is_match(name)
}

/// What a call makes its argument safe for, by the call's name. 0 if nothing.
pub fn cleans(l: Lang, p: &str, name: &str) -> u16 {
    if harmless(name) && !(name == "find_index") { return ALL; }
    match name {
        "real_escape_string" | "mysqli_real_escape_string" | "mysql_real_escape_string" | "mysql_escape_string" | "addslashes" | "pg_escape_string" | "escapeString" | "esc_sql" | "sqlite_escape_string" | "EscapeString" if l == Lang::Php || name == "EscapeString" => return QUOTED | if name == "EscapeString" { HTML } else { 0 },
        "quote" if l == Lang::Php || l == Lang::Ruby => return SQL,
        "escapeId" | "encodeForSQL" | "escape_literal" | "escapeLiteral" | "escapeIdentifier" | "QuoteIdentifier" | "QuoteLiteral" | "pg_escape_literal" | "sanitize_sql" | "sanitize_sql_array" | "sanitize_sql_like" | "quote_table_name" | "quote_column_name" => return SQL,
        "escapeshellarg" | "escapeshellcmd" | "shellescape" | "shellEscape" | "encodeForOS" => return CMD,
        "quote" if p.starts_with("shlex") || p.starts_with("pipes") || p.starts_with("shell") || p == "quote" => return CMD | HTML,
        "escape" if p.starts_with("Shellwords") => return CMD,
        "escape" if re!(r"(?i)sql|conn|pool|db").is_match(p) && l == Lang::Js => return SQL,
        "escape" if p.starts_with("re.") || p.starts_with("Regexp") => return CODE,
        "basename" | "GetFileName" | "Base" | "secure_filename" | "safe_join" | "getName" | "safeFileName" | "sanitizeFilename" | "sanitize_filename" | "sanitize_file_name" | "GetFileNameWithoutExtension" | "get_valid_filename" => return PATH,
        "ldap_escape" | "escape_filter_chars" | "encodeForLDAP" | "encodeForDN" | "escapeLDAPSearchFilter" | "escapeForLDAP" | "EscapeFilter" => return LDAP,
        "encodeForXPath" | "escapeXPath" => return XPATH,
        "literal_eval" | "to_json" | "json_encode" | "stringify" | "dumps" | "jsonify" | "to_json_string" | "Marshal" | "Serialize" | "SerializeObject" | "writeValueAsString" => return HTML,
        "encodeURIComponent" | "urlencode" | "rawurlencode" | "quote_plus" | "QueryEscape" | "PathEscape" | "UrlEncode" | "encode_www_form_component" | "url_encode" | "EscapeDataString" => return HTML | URL | REDIR | PATH | SQL,
        "quote" => return HTML | URL | REDIR,
        "encode" if p.contains("URLEncoder") => return HTML | URL | REDIR | PATH | SQL,
        "encode" if re!(r"(?i)html|entities|^he\.").is_match(p) => return HTML,
        "htmlspecialchars" | "htmlentities" | "strip_tags" | "html_escape" | "h" | "escapeHtml" | "escapeHtml4" | "escapeHtml3" | "escapeHTML" | "escapeXml" | "escapeXml10" | "escapeXml11" | "htmlEscape" | "HTMLEscapeString" | "HtmlEncode" | "HtmlAttributeEncode" | "esc_html" | "esc_attr" | "esc_url" | "esc_js" | "wp_kses" | "wp_kses_post" | "forHtml" | "forHtmlContent" | "forHtmlAttribute" | "encodeForHTML" | "encodeForHTMLAttribute" | "encodeForJavaScript" | "encodeForCSS" | "encodeForURL" | "clean" | "purify" | "filterXSS" | "xss" | "conditional_escape" | "format_html" | "sanitize" | "escape" | "e" | "strip_all_tags" | "sanitizeHtml" | "sanitizeHTML" => return HTML | if name.starts_with("encodeForURL") { URL | REDIR } else { 0 },
        _ => {}
    }
    0
}

/// A project's own cleaning function we can't see into.
pub fn sounds_clean(name: &str) -> u16 {
    if !re!(r"(?i)escape|saniti[sz]e|purify|encode|clean").is_match(name) { return 0; }
    if re!(r"(?i)sql").is_match(name) { SQL } else if re!(r"(?i)shell|cmd|arg").is_match(name) { CMD } else if re!(r"(?i)path|file").is_match(name) { PATH } else if re!(r"(?i)html|xss|text").is_match(name) { HTML } else { HTML | DOUBT }
}

/// The value passed in comes back out, perhaps changed a little.
pub fn passes(name: &str) -> bool {
    re!(r"(?i)^(join|resolve|normalize|concat|format|sprintf|vsprintf|sprint|sprintln|unquote|unquote_plus|unquote_to_bytes|urldecode|rawurldecode|url_?decode|html_entity_decode|htmlspecialchars_decode|decode|decodeuricomponent|decodeuri|encodeuri|unescape|encode|b64decode|b64encode|urlsafe_b64decode|base64_decode|base64_encode|decodebase64|encodebase64|decodestring|atob|btoa|tostring|to_s|to_str|string|str|text|trim|trimstart|trimend|trimspace|strip|lstrip|rstrip|ltrim|rtrim|chop|chomp|lower|upper|tolower|toupper|tolowercase|touppercase|downcase|upcase|capitalize|title|strtolower|strtoupper|ucfirst|ucwords|lcfirst|replace|replaceall|replacefirst|str_replace|str_ireplace|preg_replace|substr_replace|gsub|sub|split|splitlines|explode|implode|partition|substr|substring|mb_substr|slice|splice|charat|repeat|padstart|padend|nl2br|stripslashes|stripcslashes|json_decode|parse|loads|parse_qs|parse_qsl|urlparse|parse_url|parse_str|urljoin|urlsplit|from|frombytes|assign|merge|extend|defaults|clone|clonedeep|copy|deepcopy|list|tuple|dict|set|map|filter|reversed|sorted|reverse|sort|array_merge|array_map|array_values|array_filter|array_shift|array_pop|array_keys|current|reset|end|next|valueof|copyof|aslist|of|get|getordefault|getorelse|get_or_default|orelse|or_else|pop|shift|first|last|item|items|values|keys|entries|at|fields|bytes|getbytes|tobytes|toarray|to_a|to_h|to_sym|to_param|firstordefault|first_or_default|abspath|realpath|expanduser|expandvars|normpath|expand_path|combine|getfullpath|clean|abs|uri|url|topath|fromslash|toslash|getvalue|value|values_list|permit|require|fetch|dig|symbolize_keys|with_indifferent_access|to_unsafe_h|intern|freeze|dup|itself|presence|try|then|tap|compact|flatten|uniq|await|all|next_element|nextelement|group|groups|iconv|mb_convert_encoding|utf8_encode|utf8_decode|iterator|stream|collect|readline|readlines|read|readall|readasstring|readtoend|readtoendasync|getheader|getinputstream|bufferedreader|inputstreamreader|optional|ofnullable|requirenonnull|deserialize|unmarshal|sprintf_s|f|strval|settype|vformat|template_string|dedent|fill|wrap|cast|coerce|unserialize)$").is_match(name)
}

/// Adds its argument to the thing it is called on.
pub fn collects(name: &str) -> bool { matches!(name, "push" | "add" | "append" | "put" | "set" | "insert" | "extend" | "unshift" | "addAll" | "putAll" | "update" | "addElement" | "Append" | "AppendLine" | "AppendFormat" | "Add" | "write" | "WriteString" | "array_push" | "setdefault" | "concat" | "addFirst" | "addLast" | "offer" | "enqueue" | "store" | "setProperty") }

/// Whatever is passed in is filled with visitor input: json.NewDecoder(r.Body).Decode(&x)
pub fn fills(l: Lang, name: &str) -> bool { l == Lang::Go && matches!(name, "Bind" | "ShouldBind" | "ShouldBindJSON" | "BindJSON" | "ShouldBindQuery" | "BindQuery" | "ShouldBindUri" | "BodyParser" | "QueryParser" | "ShouldBindWith" | "BindUri") }

pub fn database(recv: &str) -> bool {
    re!(r"(?i)(^|[._]|this\.)\w*(db|conn|connection|pool|client|knex|sequelize|mysql|mysqli|pg|postgres|sqlite\d?|sql|database|cursor|cur|session|engine|stmt|statement|manager|em|jdbc\w*|jdbctemplate|template|tx|trx|transaction|query_?runner|prisma|pdo|dbh|link|con|wpdb|repo|repository|objects|capsule|orm|dao|querier|db\(\)|connection\(\)|getconnection\(\)|cursor\(\)|createstatement\(\))$|^(DB|User|ActiveRecord\w*|\w*Model)$").is_match(recv)
}

/// Does this text read as SQL?
pub fn is_sql(t: &str) -> bool {
    let t = if t.len() > 1500 { &t[..(1000..1500).rev().find(|i| t.is_char_boundary(*i)).unwrap_or(0)] } else { t };
    re!(r"(?is)^[\s(]*(select\b.+\bfrom\b|select\s+(\*|count|max|min|\w+\s*,)|insert\s+(ignore\s+)?into\b|update\s+\S+\s+set\b|delete\s+from\b|replace\s+into\b|(drop|alter|create|truncate)\s+(table|database|user|view|index)\b|with\s+\w+\s+as\s*\(|exec(ute)?\s+\w+\s+@?\w|merge\s+into\b|(from|update|delete)\s+[A-Z]\w+\s+(\w+\s+)?(where|set)\b|\{\s*call\s|call\s+\w+\s*\()").is_match(t)
}
/// A piece that is only ever added to a query: ` WHERE name = '`
pub fn is_sql_piece(t: &str) -> bool { re!(r"(?i)^\s*(where|and|or|order\s+by|group\s+by|limit|having|set|values|union(\s+all)?|(inner\s+|left\s+|right\s+)?join|in|like)\b.*(=|\blike\b|\bin\b|<|>|\bby\b|\blimit\b|\()|\b[\w.`]+\s*(=|<>|!=|<=?|>=?|\s+(NOT\s+)?LIKE|\s+(NOT\s+)?IN|\s+ILIKE)\s*\(?['\x22%]*$").is_match(t) }
