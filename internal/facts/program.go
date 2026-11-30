package facts

// Program 是一次扫描得到的程序事实。规则与验证器只读这份结构，不再回看对话。
type Program struct {
	Root     string
	Module   string
	Requires []string
	Files    []File
	Funcs    []Func
	Calls    []Call
	Flows    []Flow
	Markers  []Marker
	Secrets  []Secret
	Notes    []string
}

type File struct {
	Path    string
	Pkg     string
	Imports map[string]bool
}

type Param struct {
	Name   string
	Type   string
	Source bool
}

type Func struct {
	ID        string
	Name      string
	Pkg       string
	File      string
	Line      int
	Handler   bool
	Sensitive bool
	Reachable bool
	Params    []Param
}

type Arg struct {
	Index   int
	Kind    string
	Text    string
	Const   bool
	Idents  []string
	Tainted bool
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
	Args        []Arg
	Evidence    string
}

type Flow struct {
	FuncID    string
	Lhs       []string
	RhsIdents []string
	Source    bool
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

func (p *Program) FindCall(file string, line int, sel, funcID string) *Call {
	for i := range p.Calls {
		c := &p.Calls[i]
		if c.File == file && c.Line == line && c.Sel == sel && (funcID == "" || c.FuncID == funcID) {
			return c
		}
	}
	return nil
}
