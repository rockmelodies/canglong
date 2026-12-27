package facts

import (
	"path"
	"path/filepath"
	"strings"
)

// Program 是一次扫描得到的程序事实。规则与验证器只读这份结构，不再回看对话。
type Program struct {
	Root     string
	Module   string
	Requires []string
	Files    []File
	Funcs    []Func
	Calls    []Call
	Flows    []Flow
	Returns  []Return
	Markers  []Marker
	Secrets  []Secret
	Surfaces []Surface
	Notes    []string

	pkgByImport map[string]string
}

type File struct {
	Path    string
	Pkg     string
	Imports map[string]bool
	Aliases map[string]string
}

type Param struct {
	Name       string
	Type       string
	Source     bool
	SourceKind string
}

type Func struct {
	ID             string
	Name           string
	Pkg            string
	File           string
	Line           int
	Handler        bool
	Entry          bool
	Sensitive      bool
	Reachable      bool
	ReturnsTainted bool
	Params         []Param
}

type Arg struct {
	Index      int
	Kind       string
	Text       string
	Const      bool
	Idents     []string
	Tainted    bool
	Sanitized  bool
	Sanitizer  string
	SourceKind string
}

type Call struct {
	Pkg         string
	FuncID      string
	File        string
	Line        int
	Sel         string
	PkgPath     string
	Recv        string
	LocalCallee string
	Domain      string
	Category    string
	Args        []Arg
	Evidence    string
}

type Flow struct {
	FuncID     string
	Lhs        []string
	RhsIdents  []string
	Source     bool
	SourceKind string
	Sanitized  bool
	Sanitizer  string
	CallLocal  string
	CallRecv   string
	CallSel    string
	CallPkg    string
}

// Return 记录 return 表达式，供函数返回值污点摘要使用。
type Return struct {
	FuncID     string
	Idents     []string
	Source     bool
	SourceKind string
	Sanitized  bool
	Sanitizer  string
	CallLocal  string
	CallRecv   string
	CallSel    string
	CallPkg    string
}

// Surface 是一个可能接收外部数据的汇点位置，覆盖账本用它和假设数量对账。
type Surface struct {
	Domain   string
	Category string
	File     string
	Line     int
	FuncID   string
	Sel      string
}

type Marker struct {
	Kind     string
	FuncID   string
	File     string
	Line     int
	Evidence string
}

type Secret struct {
	Name     string
	FuncID   string
	File     string
	Line     int
	Evidence string
}

// ExternalHit 是外部确定性工具的输出，进入流水线时仍是假设。
type ExternalHit struct {
	Source   string
	ID       string
	Title    string
	Detail   string
	File     string
	Line     int
	Severity string
	CWE      string
}

func (p *Program) FileOf(path string) *File {
	for i := range p.Files {
		if p.Files[i].Path == path {
			return &p.Files[i]
		}
	}
	return nil
}

func (p *Program) Imports(file, path string) bool {
	f := p.FileOf(file)
	if f == nil || f.Imports == nil {
		return false
	}
	return f.Imports[path]
}

func (p *Program) FuncByID(id string) *Func {
	if id == "" {
		return nil
	}
	for i := range p.Funcs {
		if p.Funcs[i].ID == id {
			return &p.Funcs[i]
		}
	}
	return nil
}

func (p *Program) Lookup(pkg, name string) *Func {
	for i := range p.Funcs {
		if p.Funcs[i].Pkg == pkg && p.Funcs[i].Name == name {
			return &p.Funcs[i]
		}
	}
	return nil
}

// LookupMethod 按接收者名字匹配同包方法。先找精确的 recv.name；
// 没有再找唯一的 .name 后缀，避免把同名方法混在一起。
func (p *Program) LookupMethod(pkg, recv, name string) *Func {
	if name == "" {
		return nil
	}
	exact := recv + "." + name
	var suffix *Func
	ambiguous := false
	for i := range p.Funcs {
		fn := &p.Funcs[i]
		if fn.Pkg != pkg {
			continue
		}
		if fn.Name == exact {
			return fn
		}
		if strings.HasSuffix(fn.Name, "."+name) {
			if suffix == nil {
				suffix = fn
			} else {
				ambiguous = true
			}
		}
	}
	if ambiguous {
		return nil
	}
	return suffix
}

// Callee 解析一次本地调用的目标函数；本包普通函数优先，其次按方法名匹配。
func (p *Program) Callee(pkg, local, recv, sel string) *Func {
	return p.Resolve(pkg, local, recv, sel, "")
}

// Resolve 在本包之外，再按导入路径查找本模块里的跨包函数。
func (p *Program) Resolve(pkg, local, recv, sel, pkgPath string) *Func {
	if local != "" {
		return p.Lookup(pkg, local)
	}
	if pkgPath != "" && sel != "" {
		if fn := p.LookupImport(pkgPath, sel); fn != nil {
			return fn
		}
	}
	if recv != "" && sel != "" {
		return p.LookupMethod(pkg, recv, sel)
	}
	return nil
}

// LookupImport 按导入路径查找本模块函数，避免不同目录下的同名包互相干扰。
func (p *Program) LookupImport(importPath, name string) *Func {
	if importPath == "" || name == "" {
		return nil
	}
	if p.pkgByImport != nil {
		if _, ok := p.pkgByImport[importPath]; !ok {
			return nil
		}
	}
	for i := range p.Funcs {
		fn := &p.Funcs[i]
		if fn.Name == name && p.importPathOf(fn.File) == importPath {
			return fn
		}
	}
	return nil
}

func (p *Program) indexLocalPackages() {
	p.pkgByImport = map[string]string{}
	for i := range p.Files {
		f := &p.Files[i]
		if ip := p.importPathOf(f.Path); ip != "" {
			p.pkgByImport[ip] = f.Pkg
		}
	}
}

func (p *Program) importPathOf(file string) string {
	if p.Module == "" || file == "" {
		return ""
	}
	dir := path.Dir(filepath.ToSlash(file))
	if dir == "." || dir == "" {
		return p.Module
	}
	return p.Module + "/" + dir
}

func (p *Program) FindCall(file string, line int, sel, funcID string) *Call {
	for i := range p.Calls {
		c := &p.Calls[i]
		if c.File == file && c.Line == line && c.Sel == sel && (funcID == "" || c.FuncID == funcID) {
			return c
		}
	}
	return nil
}
