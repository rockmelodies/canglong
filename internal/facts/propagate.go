package facts

import "strings"

// propagate 在函数内做不动点污点传播，并沿本包与本模块跨包调用传递参数与返回值污点。
// 验证器只相信这里写下的 Tainted/Sanitized 标记，不相信规则文本里的“看起来像”。
func propagate(p *Program) {
	tainted := map[string]map[string]bool{}
	sanitized := map[string]map[string]string{}
	dirty := map[string]map[string]bool{}
	sourceKinds := map[string]map[string]string{}
	returnsTainted := map[string]bool{}
	returnsSanitized := map[string]string{}
	returnsDirty := map[string]bool{}
	returnsSourceKind := map[string]string{}
	for i := range p.Funcs {
		fn := &p.Funcs[i]
		tainted[fn.ID] = map[string]bool{}
		sanitized[fn.ID] = map[string]string{}
		dirty[fn.ID] = map[string]bool{}
		sourceKinds[fn.ID] = map[string]string{}
		for _, prm := range fn.Params {
			if prm.Source && prm.Name != "" {
				tainted[fn.ID][prm.Name] = true
				if prm.SourceKind != "" {
					sourceKinds[fn.ID][prm.Name] = prm.SourceKind
				}
			}
		}
	}
	flows := map[string][]Flow{}
	for _, fl := range p.Flows {
		flows[fl.FuncID] = append(flows[fl.FuncID], fl)
	}
	returns := map[string][]Return{}
	for _, ret := range p.Returns {
		returns[ret.FuncID] = append(returns[ret.FuncID], ret)
	}

	mark := func(m map[string]map[string]bool, id, name string) bool {
		if name == "" {
			return false
		}
		if m[id] == nil {
			m[id] = map[string]bool{}
		}
		if m[id][name] {
			return false
		}
		m[id][name] = true
		return true
	}
	setSan := func(id, name, kind string) bool {
		if name == "" || kind == "" {
			return false
		}
		if sanitized[id] == nil {
			sanitized[id] = map[string]string{}
		}
		if sanitized[id][name] == kind {
			return false
		}
		sanitized[id][name] = kind
		return true
	}
	setKind := func(id, name, kind string) bool {
		if name == "" || kind == "" {
			return false
		}
		if sourceKinds[id] == nil {
			sourceKinds[id] = map[string]string{}
		}
		if sourceKinds[id][name] == kind {
			return false
		}
		sourceKinds[id][name] = kind
		return true
	}

	for iter := 0; iter < 12; iter++ {
		changed := false
		for i := range p.Funcs {
			fn := &p.Funcs[i]
			for _, fl := range flows[fn.ID] {
				carries := fl.Source || anyIdent(fl.RhsIdents, tainted[fn.ID])
				san := fl.Sanitizer
				kind := fl.SourceKind
				if kind == "" {
					kind = firstKind(fl.RhsIdents, sourceKinds[fn.ID])
				}
				if fl.CallLocal != "" || fl.CallPkg != "" || (fl.CallRecv != "" && fl.CallSel != "") {
					if callee := p.Resolve(fn.Pkg, fl.CallLocal, fl.CallRecv, fl.CallSel, fl.CallPkg); callee != nil {
						if returnsTainted[callee.ID] {
							carries = true
						}
						if san == "" {
							san = returnsSanitized[callee.ID]
						}
						if kind == "" {
							kind = returnsSourceKind[callee.ID]
						}
					}
				}
				if !carries {
					continue
				}
				for _, lhs := range fl.Lhs {
					changed = mark(tainted, fn.ID, lhs) || changed
					if kind != "" {
						changed = setKind(fn.ID, lhs, kind) || changed
					}
					if san != "" {
						changed = setSan(fn.ID, lhs, san) || changed
					} else {
						changed = mark(dirty, fn.ID, lhs) || changed
					}
				}
			}
			for _, ret := range returns[fn.ID] {
				carries := ret.Source || anyIdent(ret.Idents, tainted[fn.ID])
				san := ret.Sanitizer
				kind := ret.SourceKind
				if kind == "" {
					kind = firstKind(ret.Idents, sourceKinds[fn.ID])
				}
				if ret.CallLocal != "" || ret.CallPkg != "" || (ret.CallRecv != "" && ret.CallSel != "") {
					if callee := p.Resolve(fn.Pkg, ret.CallLocal, ret.CallRecv, ret.CallSel, ret.CallPkg); callee != nil {
						if returnsTainted[callee.ID] {
							carries = true
						}
						if san == "" {
							san = returnsSanitized[callee.ID]
						}
						if kind == "" {
							kind = returnsSourceKind[callee.ID]
						}
					}
				}
				if !carries {
					continue
				}
				if !returnsTainted[fn.ID] {
					returnsTainted[fn.ID] = true
					changed = true
				}
				if kind != "" && returnsSourceKind[fn.ID] == "" {
					returnsSourceKind[fn.ID] = kind
					changed = true
				}
				if san != "" {
					if returnsSanitized[fn.ID] == "" {
						returnsSanitized[fn.ID] = san
						changed = true
					}
				} else {
					returnsDirty[fn.ID] = true
				}
			}
		}
		for i := range p.Calls {
			c := &p.Calls[i]
			callee := p.Resolve(c.Pkg, c.LocalCallee, c.Recv, c.Sel, c.PkgPath)
			if callee == nil {
				continue
			}
			for _, arg := range c.Args {
				if arg.Index < 0 || arg.Index >= len(callee.Params) {
					continue
				}
				name := callee.Params[arg.Index].Name
				if name == "" {
					continue
				}
				carries := argCarries(c.FuncID, arg, tainted)
				if carries {
					changed = mark(tainted, callee.ID, name) || changed
					if k := argSourceKind(c.FuncID, arg, sourceKinds); k != "" {
						changed = setKind(callee.ID, name, k) || changed
					}
				}
				if s := argSanitizer(c.FuncID, arg, sanitized, dirty); s != "" {
					changed = setSan(callee.ID, name, s) || changed
				} else if carries {
					changed = mark(dirty, callee.ID, name) || changed
				}
			}
		}
		if !changed {
			break
		}
	}
	for id := range returnsSanitized {
		if returnsDirty[id] {
			delete(returnsSanitized, id)
		}
	}
	for i := range p.Funcs {
		p.Funcs[i].ReturnsTainted = returnsTainted[p.Funcs[i].ID]
	}
	for i := range p.Calls {
		c := &p.Calls[i]
		for j := range c.Args {
			c.Args[j].Tainted = argCarries(c.FuncID, c.Args[j], tainted)
			if k := argSourceKind(c.FuncID, c.Args[j], sourceKinds); k != "" {
				c.Args[j].SourceKind = k
			}
			if s := argSanitizer(c.FuncID, c.Args[j], sanitized, dirty); s != "" {
				c.Args[j].Sanitized = true
				if c.Args[j].Sanitizer == "" {
					c.Args[j].Sanitizer = s
				}
			}
		}
	}
}

func argCarries(funcID string, arg Arg, tainted map[string]map[string]bool) bool {
	if arg.Const {
		return false
	}
	if arg.Kind == "source" {
		return true
	}
	return anyIdent(arg.Idents, tainted[funcID])
}

// argSanitizer 返回能覆盖该参数的强清理函数。一个表达式里只要还有未清理的
// 变量，就不把它当作已清理，避免把真实污点误判成安全。
func argSanitizer(funcID string, arg Arg, sanitized map[string]map[string]string, dirty map[string]map[string]bool) string {
	if arg.Const {
		return ""
	}
	if arg.Sanitizer != "" {
		return arg.Sanitizer
	}
	if anyIdent(arg.Idents, dirty[funcID]) {
		return ""
	}
	for _, id := range arg.Idents {
		if s := sanitized[funcID][id]; s != "" {
			return s
		}
	}
	return ""
}

func anyIdent(ids []string, set map[string]bool) bool {
	for _, id := range ids {
		if set[id] {
			return true
		}
	}
	return false
}

func firstKind(ids []string, kinds map[string]string) string {
	for _, id := range ids {
		if k := kinds[id]; k != "" {
			return k
		}
	}
	return ""
}

func argSourceKind(funcID string, arg Arg, kinds map[string]map[string]string) string {
	if arg.SourceKind != "" {
		return arg.SourceKind
	}
	return firstKind(arg.Idents, kinds[funcID])
}

// markReachable 从 main、init、HTTP 处理函数和路由注册点做可达性闭包。
func markReachable(p *Program) {
	index := map[string][]string{}
	for i := range p.Funcs {
		fn := &p.Funcs[i]
		key := fn.Pkg + "\x00" + fn.Name
		index[key] = append(index[key], fn.ID)
	}
	byID := map[string]*Func{}
	for i := range p.Funcs {
		byID[p.Funcs[i].ID] = &p.Funcs[i]
	}
	var seeds []string
	add := func(id string) {
		if id != "" {
			seeds = append(seeds, id)
		}
	}
	for i := range p.Funcs {
		fn := &p.Funcs[i]
		if fn.Name == "main" || fn.Name == "init" || fn.Handler || fn.Entry {
			add(fn.ID)
		}
	}
	adj := map[string][]string{}
	for i := range p.Calls {
		c := &p.Calls[i]
		if isRoute(c.Sel) {
			caller := byID[c.FuncID]
			if caller == nil {
				continue
			}
			for _, arg := range c.Args {
				if len(arg.Idents) == 0 {
					continue
				}
				// 跳过匿名函数体，避免把闭包里的普通标识符当成处理器。
				if strings.Contains(arg.Text, "func(") || strings.Contains(arg.Text, "{") {
					continue
				}
				// 路由处理器既可能是包级函数，也可能是方法值（h.List）或跨包函数（store.Find）。
				name := arg.Idents[len(arg.Idents)-1]
				for _, id := range index[caller.Pkg+"\x00"+name] {
					add(id)
				}
				if callee := p.LookupMethod(caller.Pkg, "", name); callee != nil {
					add(callee.ID)
				}
				if len(arg.Idents) >= 2 {
					if f := p.FileOf(caller.File); f != nil {
						if ip := f.Aliases[arg.Idents[0]]; ip != "" {
							if callee := p.LookupImport(ip, name); callee != nil {
								add(callee.ID)
							}
						}
					}
				}
			}
		}
		caller := byID[c.FuncID]
		if caller == nil {
			continue
		}
		if callee := p.Resolve(caller.Pkg, c.LocalCallee, c.Recv, c.Sel, c.PkgPath); callee != nil {
			adj[c.FuncID] = append(adj[c.FuncID], callee.ID)
		}
	}
	seen := map[string]bool{}
	q := seeds
	for len(q) > 0 {
		id := q[0]
		q = q[1:]
		if seen[id] {
			continue
		}
		seen[id] = true
		q = append(q, adj[id]...)
	}
	for i := range p.Funcs {
		p.Funcs[i].Reachable = seen[p.Funcs[i].ID]
	}
}

func isRoute(sel string) bool {
	switch sel {
	case "HandleFunc", "Handle", "GET", "POST", "PUT", "DELETE", "PATCH", "Any":
		return true
	default:
		return false
	}
}
