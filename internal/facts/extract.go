package facts

import (
	"context"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	secretName = regexp.MustCompile(`(?i)(pass(word|wd)?|secret|api[_-]?key|access[_-]?key|private[_-]?key|token|credential)`)
	sensitive  = regexp.MustCompile(`(?i)(token|password|passwd|secret|api[-_]?key|nonce|session|otp|credential)`)
)

// Options 控制事实提取的范围。
type Options struct {
	IncludeTests bool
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
			if d.IsDir() {
				if path != root && (strings.HasPrefix(name, ".") || skipDir(name)) {
					return filepath.SkipDir
				}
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
	for _, pth := range b.imports {
		impSet[pth] = true
	}
	prog.Files = append(prog.Files, File{Path: b.file, Pkg: b.pkg, Imports: impSet})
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
					if _, ok := vs.Values[i].(*ast.BasicLit); ok {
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
		}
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
					if _, ok := vs.Values[i].(*ast.BasicLit); ok {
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
		case *ast.KeyValueExpr:
			b.addSkipVerify(st)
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
	var rhsIdents []string
	source := false
	for i, r := range st.Rhs {
		rhsIdents = append(rhsIdents, identsOf(r)...)
		if isSourceExpr(b.expr(r)) {
			source = true
		}
		if i < len(lhs) {
			b.maybeSecret(lhs[i], r, b.line(st), b.fn.ID)
		}
	}
	if len(lhs) > 0 {
		b.prog.Flows = append(b.prog.Flows, Flow{
			FuncID: b.fn.ID, Lhs: lhs, RhsIdents: unique(rhsIdents), Source: source,
		})
	}
}

func (b *builder) addRange(st *ast.RangeStmt) {
	id, ok := st.Value.(*ast.Ident)
	if !ok || id.Name == "_" {
		return
	}
	text := b.expr(st.X)
	b.prog.Flows = append(b.prog.Flows, Flow{
		FuncID:    b.fn.ID,
		Lhs:       []string{id.Name},
		RhsIdents: identsOf(st.X),
		Source:    isSourceExpr(text),
	})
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
			b.maybeSecret(name.Name, val, b.line(name), b.fn.ID)
			b.prog.Flows = append(b.prog.Flows, Flow{
				FuncID:    b.fn.ID,
				Lhs:       []string{name.Name},
				RhsIdents: identsOf(val),
				Source:    isSourceExpr(b.expr(val)),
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
	if local != "" || interesting(sel, pkgPath) {
		b.prog.Calls = append(b.prog.Calls, c)
	}
	b.maybePerm(call, pkgPath, sel)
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
	ev := name + " = " + trim(lit.Value, 80)
	b.prog.Secrets = append(b.prog.Secrets, Secret{
		Name: name, FuncID: funcID, File: b.file, Line: line, Evidence: ev,
	})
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
			return Arg{
				Kind:   "concat",
				Const:  l.Const && r.Const,
				Text:   trim(b.expr(e), 120),
				Idents: unique(append(append([]string{}, l.Idents...), r.Idents...)),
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
		return Arg{Kind: kind, Text: text, Idents: identsOf(e)}
	default:
		text := trim(b.expr(e), 160)
		kind := "expr"
		if isSourceExpr(text) {
			kind = "source"
		}
		return Arg{Kind: kind, Text: text, Idents: identsOf(e)}
	}
	text := trim(b.expr(e), 160)
	kind := "expr"
	if isSourceExpr(text) {
		kind = "source"
	}
	return Arg{Kind: kind, Text: text, Idents: identsOf(e)}
}

func (b *builder) fileHasImport(path string) bool {
	for _, p := range b.imports {
		if p == path {
			return true
		}
	}
	return false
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

func interesting(sel, pkg string) bool {
	switch pkg {
	case "os/exec":
		return sel == "Command" || sel == "CommandContext"
	case "os", "io/ioutil":
		switch sel {
		case "ReadFile", "WriteFile", "Open", "OpenFile", "Create", "Remove", "RemoveAll", "Rename", "Mkdir", "MkdirAll", "Chmod":
			return true
		}
	case "net/http":
		switch sel {
		case "Get", "Post", "Head", "PostForm", "NewRequest", "NewRequestWithContext", "Redirect",
			"ListenAndServe", "ListenAndServeTLS", "HandleFunc", "Handle":
			return true
		}
	case "crypto/md5", "crypto/sha1", "crypto/des", "crypto/rc4":
		return true
	case "math/rand":
		return true
	case "path/filepath":
		return sel == "Join" || sel == "JoinLocal"
	}
	switch sel {
	case "Query", "QueryContext", "QueryRow", "QueryRowContext", "Exec", "ExecContext",
		"HandleFunc", "Handle", "GET", "POST", "PUT", "DELETE", "PATCH":
		return true
	default:
		return false
	}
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
	keys := []string{
		"FormValue(", "PostFormValue(", "os.Getenv(", "os.Args",
		"URL.Query(", "Header.Get(", "flag.Arg(", "Cookie(", "RequestURI",
	}
	for _, k := range keys {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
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
