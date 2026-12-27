package facts

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestPathSelectionAndIgnore(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a.go", "b.go", "a_test.go", filepath.Join("skip", "c.go")} {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("package main\nfunc f(){}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	prog, err := Extract(context.Background(), dir, Options{Paths: []string{"a.go"}})
	if err != nil || len(prog.Files) != 1 {
		t.Fatalf("paths files=%d err=%v", len(prog.Files), err)
	}
	prog, err = Extract(context.Background(), dir, Options{Ignore: []string{"**/*_test.go", "skip/**"}})
	if err != nil || len(prog.Files) != 2 {
		t.Fatalf("ignore files=%d err=%v", len(prog.Files), err)
	}
}

func TestConstFoldingAndSafeIntegerConversion(t *testing.T) {
	dir := t.TempDir()
	src := `package main

import (
	"database/sql"
	"net/http"
	"strconv"
)

const table = "users"
const query = "SELECT * FROM " + table

func handler(db *sql.DB, r *http.Request) {
	name := r.URL.Query().Get("n")
	db.Query(query)
	db.Query("SELECT * FROM users WHERE n = " + strconv.Itoa(len(name)))
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := Extract(context.Background(), dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var constQuery, numericSafe bool
	for i := range prog.Calls {
		c := &prog.Calls[i]
		if c.Category != "sql" || len(c.Args) == 0 {
			continue
		}
		if c.Args[0].Const {
			constQuery = true
		}
		if c.Args[0].Sanitizer == "strconv" || c.Args[0].Sanitized {
			numericSafe = true
		}
	}
	if !constQuery {
		t.Fatal("package const concatenation should fold to a constant SQL argument")
	}
	if !numericSafe {
		t.Fatal("strconv.Itoa should mark the concatenated SQL argument as sanitized")
	}
}

func TestTaintReturnFlowAndSanitizer(t *testing.T) {
	dir := t.TempDir()
	src := `package main

import (
	"database/sql"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
)

func helper(r *http.Request) string {
	return r.URL.Query().Get("id")
}

func handler(w http.ResponseWriter, r *http.Request) {
	db, _ := sql.Open("x", "x")
	id := helper(r)
	_, _ = strconv.Atoi(id)
	db.Query("SELECT * FROM t WHERE id = " + id)
	db.Query("SELECT * FROM t WHERE id = ?", id)
}

func readBase(w http.ResponseWriter, r *http.Request) {
	os.ReadFile(filepath.Base(r.URL.Query().Get("p")))
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := Extract(context.Background(), dir, Options{})
	if err != nil {
		t.Fatal(err)
	}

	if fn := prog.Lookup("main", "helper"); fn == nil || !fn.ReturnsTainted {
		t.Fatalf("helper 的返回值应带污点: %+v", fn)
	}

	var dynamic, parameterized, sanitized bool
	for i := range prog.Calls {
		c := &prog.Calls[i]
		if c.Category != "sql" {
			continue
		}
		if len(c.Args) == 0 {
			continue
		}
		if !c.Args[0].Const && c.Args[0].Tainted {
			dynamic = true
		}
		if c.Args[0].Const && len(c.Args) > 1 && c.Args[1].Tainted {
			parameterized = true
		}
	}
	for i := range prog.Calls {
		c := &prog.Calls[i]
		if c.Category != "file" || len(c.Args) == 0 {
			continue
		}
		if c.Args[0].Sanitized && c.Args[0].Sanitizer == "filepath.Base" {
			sanitized = true
		}
	}
	if !dynamic {
		t.Fatal("helper 返回值流入动态 SQL 后应标记为污点")
	}
	if !parameterized {
		t.Fatal("占位符参数仍应保留参数污点")
	}
	if !sanitized {
		t.Fatal("filepath.Base 应被识别为路径清理函数")
	}

	var surfaces int
	for _, s := range prog.Surfaces {
		if s.Category == "sql" {
			surfaces++
		}
	}
	if surfaces < 1 {
		t.Fatalf("动态 SQL 汇点面应记入覆盖账本: %+v", prog.Surfaces)
	}
}

func TestXSSSinkAndRPCEntry(t *testing.T) {
	dir := t.TempDir()
	src := `package main

import (
	"context"
	"database/sql"
	"net/http"
)

type lookupRequest struct{ Name string }

func Find(w http.ResponseWriter, r *http.Request) {
	_, _ = w.Write([]byte(r.URL.Query().Get("q")))
}

func (s *server) Lookup(ctx context.Context, req *lookupRequest) error {
	db, _ := sql.Open("x", "x")
	_, err := db.Query("SELECT * FROM t WHERE name = '" + req.Name + "'")
	return err
}

type server struct{}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := Extract(context.Background(), dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var xss bool
	for _, s := range prog.Surfaces {
		if s.Category == "xss" {
			xss = true
		}
	}
	if !xss {
		t.Fatal("处理函数把请求参数写入响应时应记入 XSS 汇点")
	}
	fn := prog.Lookup("main", "server.Lookup")
	if fn == nil || !fn.Entry || !fn.Reachable {
		t.Fatalf("带 context 的导出 RPC 方法应作为入口并可达: %+v", fn)
	}
	var tainted bool
	for i := range prog.Calls {
		c := &prog.Calls[i]
		if c.Category == "sql" && len(c.Args) > 0 && c.Args[0].Tainted && c.Args[0].SourceKind == "rpc" {
			tainted = true
		}
	}
	if !tainted {
		t.Fatal("RPC 请求字段流入动态 SQL 后应带上 rpc 来源")
	}
}

func TestCrossPackageTaintAndReachability(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/app\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "store"), 0o700); err != nil {
		t.Fatal(err)
	}
	mainSrc := `package main

import (
	"net/http"

	"example.com/app/store"
)

func find(w http.ResponseWriter, r *http.Request) {
	store.Find(r.URL.Query().Get("name"))
}

func main() {
	http.HandleFunc("/find", find)
}
`
	storeSrc := `package store

import "database/sql"

func Find(name string) {
	db, _ := sql.Open("sqlite3", "app.db")
	db.Query("SELECT * FROM users WHERE name = '" + name + "'")
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(mainSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "store", "store.go"), []byte(storeSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := Extract(context.Background(), dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	fn := prog.Lookup("store", "Find")
	if fn == nil || !fn.Reachable {
		t.Fatalf("跨包调用后 store.Find 应可达: %+v", fn)
	}
	var tainted bool
	for i := range prog.Calls {
		c := &prog.Calls[i]
		if c.Category == "sql" && len(c.Args) > 0 && c.Args[0].Tainted {
			tainted = true
		}
	}
	if !tainted {
		t.Fatal("HTTP 参数经跨包函数流入动态 SQL 后应带污点")
	}
}

func TestDeserCookieAndManifestFacts(t *testing.T) {
	dir := t.TempDir()
	src := `package main

import (
	"encoding/gob"
	"net/http"
)

func load(w http.ResponseWriter, r *http.Request) {
	var v map[string]string
	_ = gob.NewDecoder(r.Body).Decode(&v)
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: "x"})
	w.Header().Set("Access-Control-Allow-Origin", "*")
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"dependencies":{"lodash":"4.17.20"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	prog, err := Extract(context.Background(), dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var deser, cookie, cors, npm bool
	for _, s := range prog.Surfaces {
		switch s.Category {
		case "deserialization":
			deser = true
		case "cookie":
			cookie = true
		case "cors":
			cors = true
		}
	}
	for _, req := range prog.Requires {
		if req == "npm:lodash@4.17.20" {
			npm = true
		}
	}
	if !deser {
		t.Fatal("gob.NewDecoder 应记入反序列化汇点")
	}
	if !cookie {
		t.Fatal("缺少 HttpOnly/Secure 的 Cookie 应记入暴露面")
	}
	if !cors {
		t.Fatal("CORS * 应记入网络面")
	}
	if !npm {
		t.Fatalf("package.json 依赖应进入清单: %v", prog.Requires)
	}
}
