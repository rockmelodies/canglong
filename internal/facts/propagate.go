package facts

// propagate 在函数内做不动点污点传播，并沿同包直接调用传递一层参数污点。
// 验证器只相信这里写下的 Tainted 标记，不相信规则文本里的“看起来像”。
func propagate(p *Program) {
	tainted := map[string]map[string]bool{}
	for i := range p.Funcs {
		fn := &p.Funcs[i]
		set := map[string]bool{}
		for _, prm := range fn.Params {
			if prm.Source && prm.Name != "" {
				set[prm.Name] = true
			}
		}
		tainted[fn.ID] = set
	}
	flows := map[string][]Flow{}
	for _, fl := range p.Flows {
		flows[fl.FuncID] = append(flows[fl.FuncID], fl)
	}
	for iter := 0; iter < 8; iter++ {
		changed := false
		for i := range p.Funcs {
			fn := &p.Funcs[i]
			set := tainted[fn.ID]
			for _, fl := range flows[fn.ID] {
				if !fl.Source && !anyIdent(fl.RhsIdents, set) {
					continue
				}
				for _, lhs := range fl.Lhs {
					if lhs != "" && !set[lhs] {
						set[lhs] = true
						changed = true
					}
				}
			}
		}
		for i := range p.Calls {
			c := &p.Calls[i]
			if c.LocalCallee == "" {
				continue
			}
			callee := p.Lookup(c.Pkg, c.LocalCallee)
			if callee == nil {
				continue
			}
			for _, arg := range c.Args {
				if arg.Index < 0 || arg.Index >= len(callee.Params) {
					continue
				}
				if !argCarries(c.FuncID, arg, tainted) {
					continue
				}
				name := callee.Params[arg.Index].Name
				if name == "" || tainted[callee.ID][name] {
					continue
				}
				tainted[callee.ID][name] = true
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	for i := range p.Calls {
		c := &p.Calls[i]
		for j := range c.Args {
			c.Args[j].Tainted = argCarries(c.FuncID, c.Args[j], tainted)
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

func anyIdent(ids []string, set map[string]bool) bool {
	for _, id := range ids {
		if set[id] {
			return true
		}
	}
	return false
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
		if fn.Name == "main" || fn.Name == "init" || fn.Handler {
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
				if arg.Kind != "ident" || len(arg.Idents) != 1 {
					continue
				}
				for _, id := range index[caller.Pkg+"\x00"+arg.Idents[0]] {
					add(id)
				}
			}
		}
		if c.LocalCallee == "" {
			continue
		}
		caller := byID[c.FuncID]
		if caller == nil {
			continue
		}
		for _, id := range index[caller.Pkg+"\x00"+c.LocalCallee] {
			adj[c.FuncID] = append(adj[c.FuncID], id)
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
