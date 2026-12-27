package facts

import (
	"context"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"os"
	pathpkg "path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	secretName = regexp.MustCompile(`(?i)(pass(word|wd)?|secret|api[_-]?key|access[_-]?key|private[_-]?key|token|credential|dsn|database[_-]?url|connection[_-]?string|bearer|auth[_-]?token|refresh[_-]?token|salt)`)
	sensitive  = regexp.MustCompile(`(?i)(token|password|passwd|secret|api[-_]?key|nonce|session|otp|credential)`)
)

// sanitizerOf 返回能证明该表达式的强清理函数。只匹配表达式开头的清理调用，
// 避免把 fmt.Sprintf("... %s", filepath.Base(x)+y) 这类外层格式化误判成安全。
func sanitizerOf(text string) string {
	t := strings.TrimSpace(text)
	for _, wrap := range []string{"[]byte(", "string("} {
		if strings.HasPrefix(t, wrap) && strings.HasSuffix(t, ")") {
			t = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(t, wrap), ")"))
		}
	}
	switch {
	case strings.HasPrefix(t, "strconv.Atoi(") ||
		strings.HasPrefix(t, "strconv.Itoa(") ||
		strings.HasPrefix(t, "strconv.FormatInt(") ||
		strings.HasPrefix(t, "strconv.FormatUint(") ||
		strings.HasPrefix(t, "strconv.FormatFloat(") ||
		strings.HasPrefix(t, "strconv.FormatBool(") ||
		strings.HasPrefix(t, "strconv.ParseInt(") ||
		strings.HasPrefix(t, "strconv.ParseUint(") ||
		strings.HasPrefix(t, "strconv.ParseFloat(") ||
		strings.HasPrefix(t, "strconv.ParseBool("):
		return "strconv"
	case strings.HasPrefix(t, "filepath.Base("):
		return "filepath.Base"
	case strings.HasPrefix(t, "html.EscapeString(") ||
		strings.HasPrefix(t, "template.HTMLEscapeString(") ||
		strings.HasPrefix(t, "template.JSEscapeString("):
		return "html.EscapeString"
	case strings.HasPrefix(t, "regexp.QuoteMeta("):
		return "regexp.QuoteMeta"
	default:
		return ""
	}
}

// Options 控制事实提取的范围。
type Options struct {
	IncludeTests bool
	// Paths limits parsing to workspace-relative files or directory prefixes.
	// Empty means the whole target.
	Paths []string
	// Ignore excludes workspace-relative paths using path.Match patterns.
	Ignore []string
}

// Extract 用标准库解析器建立程序事实。解析失败的单文件会被跳过并记入 Notes。
func Extract(ctx context.Context, root string, opt Options) (*Program, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	prog := &Program{Root: root}
	fset := token.NewFileSet()
	if !info.IsDir() {
		if err := parsePath(ctx, prog, fset, root, root); err != nil {
			return nil, err
		}
		prog.Root = filepath.Dir(root)
	} else {
		n := 0
		err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil || ctx.Err() != nil {
				return ctx.Err()
			}
			name := d.Name()
			relPath := rel(root, path)
			if d.IsDir() {
				if path != root && (strings.HasPrefix(name, ".") || skipDir(name)) {
					return filepath.SkipDir
				}
				if ignoredPath(relPath, opt.Ignore) {
					return filepath.SkipDir
				}
				return nil
			}
			if !pathSelected(relPath, opt.Paths) || ignoredPath(relPath, opt.Ignore) {
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, ".pb.go") {
				return nil
			}
			if !opt.IncludeTests && strings.HasSuffix(name, "_test.go") {
				return nil
			}
			if st, err := d.Info(); err == nil && st.Size() > 1<<20 {
				prog.Notes = append(prog.Notes, "跳过大文件 "+rel(root, path))
				return nil
			}
			n++
			if n > 5000 {
				prog.Notes = append(prog.Notes, "已达到 5000 个文件上限")
				return fs.SkipAll
			}
			if err := parsePath(ctx, prog, fset, root, path); err != nil {
				prog.Notes = append(prog.Notes, rel(root, path)+": "+err.Error())
			}
			return nil
		})
		if err != nil && ctx.Err() == nil {
			return nil, err
		}
	}
	readModule(prog)
	readManifests(prog)
	prog.indexLocalPackages()
	propagate(prog)
	markReachable(prog)
	return prog, nil
}

func skipDir(name string) bool {
	switch name {
	case "vendor", "testdata", "node_modules", "third_party", "dist", "bin":
		return true
	default:
		return false
	}
}

func pathSelected(relPath string, paths []string) bool {
	if len(paths) == 0 {
		return true
	}
	relPath = strings.TrimPrefix(filepath.ToSlash(relPath), "./")
	for _, raw := range paths {
		p := strings.Trim(strings.TrimSpace(filepath.ToSlash(raw)), "/")
		if p == "" || p == "." {
			return true
		}
		if relPath == p || strings.HasPrefix(relPath, p+"/") {
			return true
		}
	}
	return false
}

func ignoredPath(relPath string, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	relPath = strings.TrimPrefix(filepath.ToSlash(relPath), "./")
	for _, raw := range patterns {
		p := strings.Trim(strings.TrimSpace(filepath.ToSlash(raw)), "/")
		if p == "" {
			continue
		}
		if ok, _ := pathpkg.Match(p, relPath); ok {
			return true
		}
		if strings.HasSuffix(p, "/**") {
			prefix := strings.TrimSuffix(p, "/**")
			if relPath == prefix || strings.HasPrefix(relPath, prefix+"/") {
				return true
			}
		}
		if strings.HasPrefix(p, "**/") {
			if ok, _ := pathpkg.Match(strings.TrimPrefix(p, "**/"), filepath.Base(relPath)); ok {
				return true
			}
		}
	}
	return false
}

func parsePath(ctx context.Context, prog *Program, fset *token.FileSet, root, path string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	src, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !utf8.Valid(src) {
		return nil
	}
	if bytesHasGenerated(src) {
		return nil
	}
	f, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
	if err != nil {
		return err
	}
	b := &builder{
		prog:    prog,
		fset:    fset,
		src:     src,
		file:    rel(root, path),
		imports: map[string]string{},
		consts:  map[string]bool{},
	}
	if f.Name != nil {
		b.pkg = f.Name.Name
	}
	for _, imp := range f.Imports {
		pth, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		local := filepath.Base(pth)
		if imp.Name != nil {
			local = imp.Name.Name
		}
		if local == "_" || local == "." {
			continue
		}
		b.imports[local] = pth
	}
	impSet := map[string]bool{}
	aliases := map[string]string{}
	for local, pth := range b.imports {
		impSet[pth] = true
		aliases[local] = pth
	}
	prog.Files = append(prog.Files, File{Path: b.file, Pkg: b.pkg, Imports: impSet, Aliases: aliases})
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || (gd.Tok != token.CONST && gd.Tok != token.VAR) {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if i >= len(vs.Values) {
					continue
				}
				if gd.Tok == token.CONST {
					if b.constExpr(vs.Values[i]) {
						b.consts[name.Name] = true
					}
				}
				b.maybeSecret(name.Name, vs.Values[i], b.line(name), "")
			}
		}
	}
	for _, decl := range f.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		b.consumeFunc(fn)
	}
	return nil
}

type builder struct {
	prog     *Program
	fset     *token.FileSet
	src      []byte
	file     string
	pkg      string
	imports  map[string]string
	consts   map[string]bool
	fn       *Func
	fnConsts map[string]bool
}

func (b *builder) consumeFunc(fn *ast.FuncDecl) {
	if fn.Name == nil || fn.Body == nil {
		return
	}
	name := fn.Name.Name
	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		name = recvName(fn.Recv.List[0].Type) + "." + name
	}
	f := Func{
		ID:        b.file + ":" + name + ":" + strconv.Itoa(b.line(fn)),
		Name:      name,
		Pkg:       b.pkg,
		File:      b.file,
		Line:      b.line(fn),
		Sensitive: sensitive.MatchString(name),
	}
	if fn.Type != nil && fn.Type.Params != nil {
		for _, field := range fn.Type.Params.List {
			typ := b.expr(field.Type)
			names := field.Names
			if len(names) == 0 {
				names = []*ast.Ident{{Name: ""}}
			}
			for _, n := range names {
				p := Param{Name: n.Name, Type: typ}
				f.Params = append(f.Params, p)
			}
		}
		if len(f.Params) >= 2 &&
			strings.Contains(f.Params[0].Type, "ResponseWriter") &&
			strings.Contains(f.Params[1].Type, "Request") {
			f.Handler = true
			f.Params[1].Source = true
			f.Params[1].SourceKind = "http"
		}
		markEntry(&f)
	}
	b.fn = &f
	b.fnConsts = map[string]bool{}
	for k, v := range b.consts {
		b.fnConsts[k] = v
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		gd, ok := n.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			return true
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if i < len(vs.Values) {
					if b.constExpr(vs.Values[i]) {
						b.fnConsts[name.Name] = true
					}
				}
			}
		}
		return true
	})
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch st := n.(type) {
		case *ast.AssignStmt:
			b.addAssign(st)
		case *ast.RangeStmt:
			b.addRange(st)
		case *ast.GenDecl:
			if st.Tok == token.VAR {
				b.addLocalVar(st)
			}
		case *ast.CallExpr:
			b.addCall(st)
		case *ast.CompositeLit:
			b.addServer(st)
			b.addCookie(st)
		case *ast.KeyValueExpr:
			b.addSkipVerify(st)
			b.addFieldSecret(st)
		case *ast.ReturnStmt:
			b.addReturn(st)
		}
		return true
	})
	b.prog.Funcs = append(b.prog.Funcs, f)
}

func (b *builder) addAssign(st *ast.AssignStmt) {
	var lhs []string
	for _, l := range st.Lhs {
		id, ok := l.(*ast.Ident)
		if ok && id.Name != "_" && id.Name != "" {
			lhs = append(lhs, id.Name)
		}
	}
	if len(lhs) == 0 || len(st.Rhs) == 0 {
		return
	}
	for i, name := range lhs {
		rhs := st.Rhs[0]
		if i < len(st.Rhs) {
			rhs = st.Rhs[i]
		}
		if b.classify(rhs).Const {
			b.fnConsts[name] = true
		} else if st.Tok == token.ASSIGN || st.Tok == token.DEFINE {
			delete(b.fnConsts, name)
		}
		text := b.expr(rhs)
		local, recv, sel, pkgPath := callTarget(rhs, b.imports)
		san := sanitizerOf(text)
		b.prog.Flows = append(b.prog.Flows, Flow{
			FuncID:    b.fn.ID,
			Lhs:       []string{name},
			RhsIdents: identsOf(rhs),
			Source:    isSourceExpr(text), SourceKind: sourceKind(text),
			Sanitized: san != "",
			Sanitizer: san,
			CallLocal: local,
			CallRecv:  recv,
			CallSel:   sel,
			CallPkg:   pkgPath,
		})
		b.maybeSecret(name, rhs, b.line(st), b.fn.ID)
	}
}

func (b *builder) addRange(st *ast.RangeStmt) {
	id, ok := st.Value.(*ast.Ident)
	if !ok || id.Name == "_" {
		return
	}
	text := b.expr(st.X)
	san := sanitizerOf(text)
	b.prog.Flows = append(b.prog.Flows, Flow{
		FuncID:    b.fn.ID,
		Lhs:       []string{id.Name},
		RhsIdents: identsOf(st.X),
		Source:    isSourceExpr(text), SourceKind: sourceKind(text),
		Sanitized: san != "",
		Sanitizer: san,
	})
}

func (b *builder) addReturn(st *ast.ReturnStmt) {
	for _, r := range st.Results {
		text := b.expr(r)
		local, recv, sel, pkgPath := callTarget(r, b.imports)
		san := sanitizerOf(text)
		b.prog.Returns = append(b.prog.Returns, Return{
			FuncID: b.fn.ID,
			Idents: identsOf(r),
			Source: isSourceExpr(text), SourceKind: sourceKind(text),
			Sanitized: san != "",
			Sanitizer: san,
			CallLocal: local,
			CallRecv:  recv,
			CallSel:   sel,
			CallPkg:   pkgPath,
		})
	}
}

func (b *builder) addLocalVar(st *ast.GenDecl) {
	for _, spec := range st.Specs {
		vs, ok := spec.(*ast.ValueSpec)
		if !ok {
			continue
		}
		for i, name := range vs.Names {
			if i >= len(vs.Values) {
				continue
			}
			val := vs.Values[i]
			text := b.expr(val)
			local, recv, sel, pkgPath := callTarget(val, b.imports)
			san := sanitizerOf(text)
			b.maybeSecret(name.Name, val, b.line(name), b.fn.ID)
			b.prog.Flows = append(b.prog.Flows, Flow{
				FuncID:    b.fn.ID,
				Lhs:       []string{name.Name},
				RhsIdents: identsOf(val),
				Source:    isSourceExpr(text), SourceKind: sourceKind(text),
				Sanitized: san != "",
				Sanitizer: san,
				CallLocal: local,
				CallRecv:  recv,
				CallSel:   sel,
				CallPkg:   pkgPath,
			})
		}
	}
}

func (b *builder) addCall(call *ast.CallExpr) {
	sel, pkgPath, recv, local := resolveFun(call.Fun, b.imports)
	c := Call{
		Pkg:         b.pkg,
		FuncID:      b.fn.ID,
		File:        b.file,
		Line:        b.line(call),
		Sel:         sel,
		PkgPath:     pkgPath,
		Recv:        recv,
		LocalCallee: local,
		Evidence:    b.snippet(call.Pos()),
	}
	for i, arg := range call.Args {
		a := b.classify(arg)
		a.Index = i
		c.Args = append(c.Args, a)
	}
	b.classifySurface(&c)
	b.maybeCORS(&c)
	if c.Category != "" || local != "" || pkgPath != "" || interesting(sel, pkgPath) {
		b.prog.Calls = append(b.prog.Calls, c)
	}
	b.maybePerm(call, pkgPath, sel)
}

// classifySurface 给调用点打上安全域和汇点类别，并把需要检查的动态汇点
// 记入覆盖账本。常量汇点不需要假设，但结构型风险（监听、弱加密）始终记账。
func (b *builder) classifySurface(c *Call) {
	domain, category, indexes, always := b.callSurface(c)
	if category == "" {
		return
	}
	c.Domain, c.Category = domain, category
	if always || anyDynamicArgs(c.Args, indexes) {
		b.prog.Surfaces = append(b.prog.Surfaces, Surface{
			Domain: domain, Category: category, File: c.File, Line: c.Line,
			FuncID: c.FuncID, Sel: c.Sel,
		})
	}
}

func (b *builder) callSurface(c *Call) (domain, category string, indexes []int, always bool) {
	sel, pkg := c.Sel, c.PkgPath
	switch {
	case isSQLCall(c, b.fileHasImport("database/sql")):
		return "injection", "sql", []int{0}, false
	case isORMCall(c):
		return "injection", "orm", []int{0}, false
	case isCmdCall(c):
		return "injection", "command", cmdArgIndexes(c), false
	case isTemplateCall(c, b.templateImport()):
		idx := templateArgIndexes(c)
		if len(idx) == 0 {
			return "", "", nil, false
		}
		return "injection", "template", idx, false
	case isFileCall(c):
		idx := []int{0}
		switch c.Sel {
		case "Rename", "Symlink", "Link", "Chown":
			idx = []int{0, 1}
		}
		return "path", "file", idx, false
	case isArchiveJoin(c, b.fileHasImport("archive/zip") || b.fileHasImport("archive/tar")):
		return "path", "archive", []int{0, 1}, false
	case isHTTPClientCall(c, b.fileHasImport("net/http")):
		return "network", "http-client", httpArgIndexes(c), false
	case isRedirectCall(c):
		return "network", "redirect", []int{2}, false
	case isXSSCall(c, b.fn):
		return "injection", "xss", xssArgIndexes(c), false
	case isDeserCall(c, b):
		return "injection", "deserialization", deserArgIndexes(c), false
	case isLogCall(c):
		return "secret", "log-leak", logArgIndexes(c), false
	case pkg == "net/http" && (sel == "ListenAndServe" || sel == "ListenAndServeTLS"):
		return "network", "server", nil, true
	case pkg == "crypto/md5" || pkg == "crypto/sha1":
		return "crypto", "hash", nil, true
	case pkg == "crypto/des" || pkg == "crypto/rc4":
		return "crypto", "cipher", nil, true
	case pkg == "math/rand" && b.fn != nil && b.fn.Sensitive:
		return "crypto", "random", nil, true
	default:
		return "", "", nil, false
	}
}

func anyDynamicArgs(args []Arg, indexes []int) bool {
	for _, i := range indexes {
		if i >= 0 && i < len(args) && !args[i].Const {
			return true
		}
	}
	return false
}

func isSQLCall(c *Call, imported bool) bool {
	if c.LocalCallee != "" || isRequestReceiver(c.Recv) {
		return false
	}
	if !imported && c.PkgPath != "database/sql" {
		return false
	}
	switch c.Sel {
	case "Query", "QueryContext", "QueryRow", "QueryRowContext", "Exec", "ExecContext", "Prepare", "PrepareContext":
		return c.PkgPath == "" || c.PkgPath == "database/sql"
	default:
		return false
	}
}

func isORMCall(c *Call) bool {
	if c.PkgPath != "" || c.LocalCallee != "" || isRequestReceiver(c.Recv) {
		return false
	}
	switch c.Sel {
	case "Raw", "Where", "Order", "Query", "QueryRow", "QueryContext", "Exec", "ExecContext":
		return len(c.Args) > 0
	default:
		return false
	}
}

// isRequestReceiver 排除常见的请求上下文变量名，避免把 c.Query("id")
// 这类取参方法误当成 ORM 或 SQL 汇点。真正的 DB 接收者通常叫 db、tx、conn。
func isRequestReceiver(name string) bool {
	switch name {
	case "c", "ctx", "r", "req", "request", "e", "ec", "ginCtx", "echoCtx":
		return true
	default:
		return false
	}
}

func isCmdCall(c *Call) bool {
	if c.PkgPath == "os/exec" {
		return c.Sel == "Command" || c.Sel == "CommandContext"
	}
	if c.PkgPath == "syscall" {
		return c.Sel == "Exec" || c.Sel == "StartProcess"
	}
	return c.PkgPath == "os" && c.Sel == "StartProcess"
}

func cmdArgIndexes(c *Call) []int {
	start := 0
	if c.Sel == "CommandContext" {
		start = 1
	}
	if c.PkgPath == "syscall" {
		start = 0
	}
	var idx []int
	for i := start; i < len(c.Args); i++ {
		idx = append(idx, i)
	}
	return idx
}

func isTemplateCall(c *Call, imported string) bool {
	fluent := c.PkgPath == "" && imported != "" && c.LocalCallee == ""
	if c.PkgPath != "text/template" && c.PkgPath != "html/template" && !fluent {
		return false
	}
	switch c.Sel {
	case "Parse", "ParseFiles":
		return true
	case "Execute", "ExecuteTemplate":
		// 链式调用只能靠文件导入判断包类型；只有 text/template 的
		// Execute 才把数据参数当作注入面，html/template 会自动转义。
		if c.PkgPath == "" {
			return imported == "text/template"
		}
		return true
	default:
		return false
	}
}

func templateArgIndexes(c *Call) []int {
	switch c.Sel {
	case "Parse", "ParseFiles":
		return []int{0}
	case "Execute":
		// text/template 不会自动按 HTML 上下文转义；html/template 会。
		if c.PkgPath == "html/template" {
			return nil
		}
		return []int{1}
	case "ExecuteTemplate":
		if c.PkgPath == "html/template" {
			return nil
		}
		return []int{2}
	default:
		return nil
	}
}

func isFileCall(c *Call) bool {
	if c.PkgPath != "os" && c.PkgPath != "io/ioutil" {
		return false
	}
	switch c.Sel {
	case "ReadFile", "WriteFile", "Open", "OpenFile", "Create", "Remove", "RemoveAll",
		"Rename", "Mkdir", "MkdirAll", "Chmod", "Chown", "ReadDir", "Stat", "Lstat",
		"Symlink", "Link", "Truncate", "TempFile", "TempDir":
		return len(c.Args) > 0
	default:
		return false
	}
}

func isArchiveJoin(c *Call, archiveImported bool) bool {
	if !archiveImported || c.PkgPath != "path/filepath" || (c.Sel != "Join" && c.Sel != "JoinLocal") {
		return false
	}
	for _, a := range c.Args {
		if containsName(a.Text) {
			return true
		}
	}
	return false
}

func containsName(s string) bool {
	return strings.Contains(s, ".Name")
}

func isHTTPClientCall(c *Call, httpImported bool) bool {
	if c.PkgPath == "net" {
		return c.Sel == "Dial" || c.Sel == "DialTimeout"
	}
	if c.PkgPath == "net/http" {
		switch c.Sel {
		case "Get", "Post", "Head", "PostForm", "NewRequest", "NewRequestWithContext":
			return true
		default:
			return false
		}
	}
	// http.Client 的方法调用无法从语法树确定接收者类型，用文件导入
	// net/http 作为提示；这类假设仍要经过污点验证。
	if httpImported && c.PkgPath == "" && c.LocalCallee == "" && !isRequestReceiver(c.Recv) {
		switch c.Sel {
		case "Get", "Post", "Head", "Do":
			return true
		}
	}
	return false
}

func httpArgIndexes(c *Call) []int {
	if c.PkgPath == "net" {
		return []int{1}
	}
	switch c.Sel {
	case "NewRequest":
		return []int{1}
	case "NewRequestWithContext":
		return []int{2}
	default:
		return []int{0}
	}
}

func isRedirectCall(c *Call) bool {
	return c.PkgPath == "net/http" && c.Sel == "Redirect"
}

func (b *builder) maybePerm(call *ast.CallExpr, pkgPath, sel string) {
	if pkgPath != "os" && pkgPath != "io/ioutil" {
		return
	}
	idx := -1
	switch sel {
	case "WriteFile":
		idx = 2
	case "OpenFile":
		idx = 3
	case "Mkdir", "MkdirAll", "Chmod":
		idx = 1
	}
	if idx < 0 || idx >= len(call.Args) || !worldWritable(call.Args[idx]) {
		return
	}
	b.marker("perm-world", b.line(call), b.snippet(call.Pos()))
}

func (b *builder) addServer(lit *ast.CompositeLit) {
	name := typeName(lit.Type)
	if name != "Server" && !strings.HasSuffix(name, ".Server") {
		return
	}
	if !b.fileHasImport("net/http") {
		return
	}
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "ReadHeaderTimeout" {
			return
		}
	}
	b.marker("server-timeout", b.line(lit), b.snippet(lit.Pos()))
}

func (b *builder) addCookie(lit *ast.CompositeLit) {
	name := typeName(lit.Type)
	if name != "Cookie" && name != "http.Cookie" {
		return
	}
	if !b.fileHasImport("net/http") {
		return
	}
	httpOnly, secure := false, false
	seenHTTPOnly, seenSecure := false, false
	unknownHTTPOnly, unknownSecure := false, false
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		id, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		switch id.Name {
		case "HttpOnly":
			seenHTTPOnly = true
			if v, ok := kv.Value.(*ast.Ident); ok {
				httpOnly = v.Name == "true"
			} else {
				unknownHTTPOnly = true
			}
		case "Secure":
			seenSecure = true
			if v, ok := kv.Value.(*ast.Ident); ok {
				secure = v.Name == "true"
			} else {
				unknownSecure = true
			}
		}
	}
	missingHTTPOnly := !unknownHTTPOnly && (!seenHTTPOnly || !httpOnly)
	missingSecure := !unknownSecure && (!seenSecure || !secure)
	if !missingHTTPOnly && !missingSecure {
		return
	}
	b.marker("cookie-insecure", b.line(lit), b.snippet(lit.Pos()))
}

func (b *builder) maybeCORS(c *Call) {
	if c.Sel != "Set" && c.Sel != "Add" {
		return
	}
	if len(c.Args) < 2 {
		return
	}
	key := strings.ToLower(strings.Trim(c.Args[0].Text, `"'`))
	val := strings.TrimSpace(strings.Trim(c.Args[1].Text, `"'`))
	if key != "access-control-allow-origin" || val != "*" {
		return
	}
	b.marker("cors-star", c.Line, c.Evidence)
}

func (b *builder) addSkipVerify(kv *ast.KeyValueExpr) {
	id, ok := kv.Key.(*ast.Ident)
	if !ok || id.Name != "InsecureSkipVerify" {
		return
	}
	val, ok := kv.Value.(*ast.Ident)
	if !ok || val.Name != "true" {
		return
	}
	b.marker("tls-skip", b.line(kv), b.snippet(kv.Pos()))
}

func (b *builder) marker(kind string, line int, evidence string) {
	funcID := ""
	if b.fn != nil {
		funcID = b.fn.ID
	}
	b.prog.Markers = append(b.prog.Markers, Marker{
		Kind: kind, FuncID: funcID, File: b.file, Line: line, Evidence: evidence,
	})
	if domain, category, ok := markerSurface(kind); ok {
		b.prog.Surfaces = append(b.prog.Surfaces, Surface{
			Domain: domain, Category: category, File: b.file, Line: line,
			FuncID: funcID, Sel: kind,
		})
	}
}

func markerSurface(kind string) (domain, category string, ok bool) {
	switch kind {
	case "perm-world":
		return "exposure", "perm", true
	case "server-timeout":
		return "network", "server", true
	case "tls-skip":
		return "crypto", "tls", true
	case "cookie-insecure":
		return "exposure", "cookie", true
	case "cors-star":
		return "network", "cors", true
	default:
		return "", "", false
	}
}

func (b *builder) maybeSecret(name string, val ast.Expr, line int, funcID string) {
	if name == "" || !secretName.MatchString(name) {
		return
	}
	lit, ok := val.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return
	}
	raw, err := strconv.Unquote(lit.Value)
	if err != nil {
		raw = strings.Trim(lit.Value, "`\"")
	}
	if len(raw) < 8 || placeholder(raw) {
		return
	}
	ev := name + " = " + maskSecret(raw)
	b.prog.Secrets = append(b.prog.Secrets, Secret{
		Name: name, FuncID: funcID, File: b.file, Line: line, Evidence: ev,
	})
	b.prog.Surfaces = append(b.prog.Surfaces, Surface{
		Domain: "secret", Category: "secret", File: b.file, Line: line,
		FuncID: funcID, Sel: "secret",
	})
}

// maskSecret 只保留足以定位字面量的前缀，避免审计报告二次泄露凭据。
func maskSecret(s string) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= 4 {
		return "***"
	}
	if len(r) > 12 {
		r = r[:12]
	}
	return string(r[:4]) + "***"
}

// addFieldSecret 覆盖结构体字面量里的凭据字段，例如 Config{APIKey: "..."}。
func (b *builder) addFieldSecret(kv *ast.KeyValueExpr) {
	id, ok := kv.Key.(*ast.Ident)
	if !ok {
		return
	}
	if lit, ok := kv.Value.(*ast.BasicLit); ok && lit.Kind == token.STRING {
		b.maybeSecret(id.Name, kv.Value, b.line(kv), b.fn.ID)
	}
}

func (b *builder) classify(e ast.Expr) Arg {
	switch n := e.(type) {
	case *ast.BasicLit:
		return Arg{Kind: "literal", Const: true, Text: trim(n.Value, 120)}
	case *ast.Ident:
		cst := n.Name == "nil" || n.Name == "true" || n.Name == "false" || b.fnConsts[n.Name]
		return Arg{Kind: "ident", Const: cst, Text: n.Name, Idents: []string{n.Name}}
	case *ast.ParenExpr:
		return b.classify(n.X)
	case *ast.BinaryExpr:
		if n.Op == token.ADD {
			l := b.classify(n.X)
			r := b.classify(n.Y)
			// 只有常量前缀 + 已清理的动态部分才继承清理属性；
			// 任何一侧仍是未清理的污点，整个拼接都不算安全。
			san := ""
			if l.Const && r.Sanitized {
				san = r.Sanitizer
			}
			if r.Const && l.Sanitized {
				san = l.Sanitizer
			}
			if l.Sanitized && r.Sanitized {
				san = l.Sanitizer
			}
			kind := l.SourceKind
			if kind == "" {
				kind = r.SourceKind
			}
			return Arg{
				Kind:       "concat",
				Const:      l.Const && r.Const,
				Text:       trim(b.expr(e), 120),
				Idents:     unique(append(append([]string{}, l.Idents...), r.Idents...)),
				Sanitized:  san != "",
				Sanitizer:  san,
				SourceKind: kind,
			}
		}
	case *ast.CallExpr:
		text := trim(b.expr(e), 160)
		sel, _, _, _ := resolveFun(n.Fun, b.imports)
		kind := "call"
		if sel == "Sprintf" {
			kind = "sprintf"
		}
		if isSourceExpr(text) {
			kind = "source"
		}
		san := sanitizerOf(text)
		arg := Arg{Kind: kind, Text: text, Idents: identsOf(e), Sanitized: san != "", Sanitizer: san, SourceKind: sourceKind(text)}
		if sel == "Sprintf" && sprintfConst(b, n) {
			arg.Const = true
		}
		return arg
	default:
		text := trim(b.expr(e), 160)
		kind := "expr"
		if isSourceExpr(text) {
			kind = "source"
		}
		san := sanitizerOf(text)
		return Arg{Kind: kind, Text: text, Idents: identsOf(e), Sanitized: san != "", Sanitizer: san, SourceKind: sourceKind(text)}
	}
	text := trim(b.expr(e), 160)
	kind := "expr"
	if isSourceExpr(text) {
		kind = "source"
	}
	san := sanitizerOf(text)
	return Arg{Kind: kind, Text: text, Idents: identsOf(e), Sanitized: san != "", Sanitizer: san, SourceKind: sourceKind(text)}
}

func markEntry(f *Func) {
	switch f.Name {
	case "Consume", "HandleMessage", "OnMessage", "ProcessMessage":
		f.Entry = true
	}
	hasCtx, reqIdx := false, -1
	for i, p := range f.Params {
		if strings.Contains(p.Type, "context.Context") {
			hasCtx = true
			continue
		}
		if reqIdx < 0 && p.Name != "" {
			reqIdx = i
		}
	}
	short := f.Name
	if i := strings.LastIndex(short, "."); i >= 0 {
		short = short[i+1:]
	}
	exported := short != "" && short[0] >= 'A' && short[0] <= 'Z'
	if hasCtx && reqIdx >= 0 && exported {
		f.Entry = true
		kind := "rpc"
		if strings.Contains(f.Params[reqIdx].Type, "Message") {
			kind = "message"
		}
		f.Params[reqIdx].Source = true
		f.Params[reqIdx].SourceKind = kind
	}
	if f.Entry {
		for i := range f.Params {
			if f.Params[i].Name != "" && !strings.Contains(f.Params[i].Type, "context.Context") {
				f.Params[i].Source = true
				if f.Params[i].SourceKind == "" {
					f.Params[i].SourceKind = "message"
				}
			}
		}
	}
}

func isXSSCall(c *Call, fn *Func) bool {
	if fn == nil || !fn.Handler {
		return false
	}
	switch c.Sel {
	case "Write", "WriteString":
		return c.PkgPath == "" || c.PkgPath == "io" || c.PkgPath == "net/http"
	case "Fprintf", "Fprint", "Fprintln":
		return c.PkgPath == "fmt"
	default:
		return false
	}
}

func xssArgIndexes(c *Call) []int {
	switch c.Sel {
	case "WriteString":
		if c.PkgPath == "io" {
			return []int{1}
		}
		return []int{0}
	case "Fprintf", "Fprint", "Fprintln":
		var idx []int
		for i := 1; i < len(c.Args); i++ {
			idx = append(idx, i)
		}
		return idx
	default:
		return []int{0}
	}
}

func sprintfConst(b *builder, call *ast.CallExpr) bool {
	if len(call.Args) == 0 {
		return false
	}
	for _, arg := range call.Args {
		if !b.classify(arg).Const {
			return false
		}
	}
	return true
}

// constExpr folds package/local constant expressions so a concatenation of
// known constants is treated as a literal, not as dynamic input.
func (b *builder) constExpr(e ast.Expr) bool {
	switch n := e.(type) {
	case *ast.BasicLit:
		return true
	case *ast.Ident:
		switch n.Name {
		case "nil", "true", "false", "iota":
			return true
		}
		return b.consts[n.Name] || b.fnConsts[n.Name]
	case *ast.ParenExpr:
		return b.constExpr(n.X)
	case *ast.UnaryExpr:
		return b.constExpr(n.X)
	case *ast.BinaryExpr:
		return b.constExpr(n.X) && b.constExpr(n.Y)
	case *ast.CallExpr:
		sel, _, _, _ := resolveFun(n.Fun, b.imports)
		return sel == "Sprintf" && sprintfConst(b, n)
	default:
		return false
	}
}

func (b *builder) fileHasImport(path string) bool {
	for _, p := range b.imports {
		if p == path {
			return true
		}
	}
	return false
}

// templateImport 返回本文件导入的模板包路径。链式调用
// template.New(...).Parse(...) 无法从语法树解析接收者类型，只能靠导入判断。
func (b *builder) templateImport() string {
	for _, p := range b.imports {
		if p == "text/template" || p == "html/template" {
			return p
		}
	}
	return ""
}

func (b *builder) line(n ast.Node) int {
	return b.fset.Position(n.Pos()).Line
}

func (b *builder) snippet(pos token.Pos) string {
	line := b.fset.Position(pos).Line
	lines := strings.Split(string(b.src), "\n")
	if line <= 0 || line > len(lines) {
		return ""
	}
	return trim(strings.TrimSpace(lines[line-1]), 180)
}

func (b *builder) expr(e ast.Expr) string {
	if e == nil {
		return ""
	}
	var buf strings.Builder
	if err := printer.Fprint(&buf, b.fset, e); err != nil {
		return ""
	}
	return buf.String()
}

func resolveFun(e ast.Expr, imports map[string]string) (sel, pkgPath, recv, local string) {
	switch n := e.(type) {
	case *ast.Ident:
		return n.Name, "", "", n.Name
	case *ast.SelectorExpr:
		sel = n.Sel.Name
		if id, ok := n.X.(*ast.Ident); ok {
			if p, ok := imports[id.Name]; ok {
				return sel, p, "", ""
			}
			return sel, "", id.Name, ""
		}
		return sel, "", "", ""
	default:
		return "", "", "", ""
	}
}

// callTarget 提取赋值或 return 右侧的直接调用目标，供返回值污点摘要使用。
func callTarget(e ast.Expr, imports map[string]string) (local, recv, sel, pkgPath string) {
	for {
		paren, ok := e.(*ast.ParenExpr)
		if !ok {
			break
		}
		e = paren.X
	}
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return "", "", "", ""
	}
	s, p, r, l := resolveFun(call.Fun, imports)
	return l, r, s, p
}

func interesting(sel, pkg string) bool {
	switch pkg {
	case "os/exec":
		return sel == "Command" || sel == "CommandContext"
	case "syscall":
		return sel == "Exec" || sel == "StartProcess"
	case "os", "io/ioutil":
		switch sel {
		case "ReadFile", "WriteFile", "Open", "OpenFile", "Create", "Remove", "RemoveAll",
			"Rename", "Mkdir", "MkdirAll", "Chmod", "Chown", "ReadDir", "Stat", "Lstat",
			"Symlink", "Link", "Truncate", "TempFile", "TempDir", "StartProcess":
			return true
		}
	case "net/http":
		switch sel {
		case "Get", "Post", "Head", "PostForm", "NewRequest", "NewRequestWithContext", "Redirect",
			"ListenAndServe", "ListenAndServeTLS", "HandleFunc", "Handle":
			return true
		}
	case "net":
		return sel == "Dial" || sel == "DialTimeout"
	case "crypto/md5", "crypto/sha1", "crypto/des", "crypto/rc4":
		return true
	case "math/rand":
		return true
	case "path/filepath":
		return sel == "Join" || sel == "JoinLocal"
	case "text/template", "html/template":
		switch sel {
		case "Parse", "ParseFiles", "Execute", "ExecuteTemplate":
			return true
		}
	case "encoding/gob", "encoding/xml", "encoding/json":
		return sel == "NewDecoder" || sel == "Decode" || sel == "Unmarshal"
	case "log", "log/slog":
		return true
	}
	if isYAMLPath(pkg) {
		return sel == "Unmarshal" || sel == "NewDecoder" || sel == "Decode"
	}
	switch sel {
	case "Query", "QueryContext", "QueryRow", "QueryRowContext", "Exec", "ExecContext",
		"Prepare", "PrepareContext", "Raw", "Where", "Order",
		"HandleFunc", "Handle", "GET", "POST", "PUT", "DELETE", "PATCH",
		"Set", "Add", "Printf", "Println", "Print", "Error", "Info", "Warn", "Debug":
		return true
	default:
		return false
	}
}

func isYAMLPath(pkg string) bool {
	return strings.Contains(pkg, "yaml")
}

func isDeserCall(c *Call, b *builder) bool {
	switch {
	case c.PkgPath == "encoding/gob" && (c.Sel == "NewDecoder" || c.Sel == "Decode"):
		return true
	case isYAMLPath(c.PkgPath) && (c.Sel == "Unmarshal" || c.Sel == "NewDecoder" || c.Sel == "Decode"):
		return true
	case c.PkgPath == "encoding/xml" && (c.Sel == "Unmarshal" || c.Sel == "NewDecoder"):
		return true
	case c.Sel == "Decode" && c.PkgPath == "" && (b.fileHasImport("encoding/gob") || yamlImported(b)):
		return true
	default:
		return false
	}
}

func yamlImported(b *builder) bool {
	for _, pth := range b.imports {
		if isYAMLPath(pth) {
			return true
		}
	}
	return false
}

func deserArgIndexes(c *Call) []int {
	if c.Sel == "NewDecoder" || c.Sel == "Unmarshal" {
		return []int{0}
	}
	return nil
}

func isLogCall(c *Call) bool {
	switch c.PkgPath {
	case "log", "log/slog":
		switch c.Sel {
		case "Print", "Printf", "Println", "Fatal", "Fatalf", "Fatalln", "Panic", "Panicf", "Panicln",
			"Error", "Info", "Warn", "Debug", "Log":
			return true
		}
	}
	return false
}

func logArgIndexes(c *Call) []int {
	var idx []int
	for i := range c.Args {
		idx = append(idx, i)
	}
	return idx
}

func worldWritable(e ast.Expr) bool {
	if v, ok := intLit(e); ok {
		return v&0o002 != 0
	}
	switch n := e.(type) {
	case *ast.SelectorExpr:
		return n.Sel.Name == "ModePerm"
	case *ast.Ident:
		return n.Name == "ModePerm"
	default:
		return false
	}
}

func intLit(e ast.Expr) (int64, bool) {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.INT {
		return 0, false
	}
	v, err := strconv.ParseInt(lit.Value, 0, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func isSourceExpr(s string) bool {
	return sourceKind(s) != ""
}

// sourceKind classifies where a tainted value enters the program. Only
// http/cli/env are external controllable entries for severity purposes.
func sourceKind(s string) string {
	httpKeys := []string{
		"FormValue(", "PostFormValue(", "URL.Query(", "Header.Get(", "Cookie(",
		"RequestURI", "PathValue(", ".URL.Path", ".URL.RawQuery", "RawQuery",
		"mux.Vars(", "chi.URLParam(", "c.Param(", "c.Query(", "c.PostForm(", "c.Form(",
		"r.Form", "r.PostForm", "r.MultipartForm", "r.Header[", "r.Body", "c.Request.Body",
		"ParseMultipartForm(", "FormFile(",
	}
	for _, k := range httpKeys {
		if strings.Contains(s, k) {
			return "http"
		}
	}
	switch {
	case strings.Contains(s, "os.Args"), strings.Contains(s, "flag.Arg("):
		return "cli"
	case strings.Contains(s, "os.Getenv("):
		return "env"
	case strings.Contains(s, "io.ReadAll("), strings.Contains(s, "json.NewDecoder("):
		return "file"
	default:
		return ""
	}
}

func identsOf(e ast.Expr) []string {
	var out []string
	ast.Inspect(e, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		switch id.Name {
		case "_", "nil", "true", "false":
			return true
		}
		out = append(out, id.Name)
		return true
	})
	return unique(out)
}

func recvName(e ast.Expr) string {
	switch n := e.(type) {
	case *ast.Ident:
		return n.Name
	case *ast.StarExpr:
		return recvName(n.X)
	case *ast.SelectorExpr:
		return n.Sel.Name
	default:
		return "recv"
	}
}

func typeName(e ast.Expr) string {
	switch n := e.(type) {
	case *ast.Ident:
		return n.Name
	case *ast.SelectorExpr:
		if id, ok := n.X.(*ast.Ident); ok {
			return id.Name + "." + n.Sel.Name
		}
		return n.Sel.Name
	case *ast.StarExpr:
		return typeName(n.X)
	default:
		return ""
	}
}

func placeholder(s string) bool {
	l := strings.ToLower(strings.TrimSpace(s))
	switch l {
	case "password", "secret", "changeme", "change_me", "token", "apikey", "api_key",
		"example", "dummy", "test", "testing", "redacted", "placeholder", "xxx", "xxxx",
		"your-api-key", "your_api_key", "todo", "fixme":
		return true
	}
	if strings.Contains(l, "example") || strings.Contains(l, "changeme") ||
		strings.Contains(l, "placeholder") || strings.Contains(l, "todo") ||
		strings.HasPrefix(l, "your-") || strings.HasPrefix(l, "<") {
		return true
	}
	return false
}

func bytesHasGenerated(src []byte) bool {
	head := src
	if len(head) > 400 {
		head = head[:400]
	}
	return strings.Contains(string(head), "Code generated") || strings.Contains(string(head), "DO NOT EDIT")
}

func rel(root, path string) string {
	if r, err := filepath.Rel(root, path); err == nil {
		return filepath.ToSlash(r)
	}
	return filepath.ToSlash(path)
}

func trim(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func unique(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func readModule(prog *Program) {
	dir := prog.Root
	for i := 0; i < 8; i++ {
		p := filepath.Join(dir, "go.mod")
		b, err := os.ReadFile(p)
		if err == nil {
			parseMod(prog, string(b))
			return
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return
		}
		dir = parent
	}
}

func parseMod(prog *Program, text string) {
	lines := strings.Split(text, "\n")
	inBlock := false
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "module":
			if len(fields) > 1 {
				prog.Module = fields[1]
			}
		case "require":
			if strings.Contains(line, "(") {
				inBlock = true
				continue
			}
			if len(fields) >= 3 {
				prog.Requires = append(prog.Requires, fields[1]+"@"+fields[2])
			}
		default:
			if inBlock {
				if fields[0] == ")" {
					inBlock = false
					continue
				}
				if len(fields) >= 2 && !strings.HasPrefix(fields[0], "//") {
					prog.Requires = append(prog.Requires, fields[0]+"@"+fields[1])
				}
			}
		}
	}
}
