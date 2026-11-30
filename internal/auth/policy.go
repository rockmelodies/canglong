package auth

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// Request 是一次访问的客体属性。
type Request struct {
	Permission string
	Target     string
	Team       string
	OwnerID    string
	Severity   string
}

// Allow 先看角色权限，再用主体和客体属性做 ABAC 收紧。
func Allow(user Principal, req Request) error {
	if !Has(user, req.Permission) {
		return errors.New("当前角色不能执行该操作")
	}
	if user.Role == RoleAdmin {
		return nil
	}
	if req.Target != "" && len(user.Scopes) > 0 && !inScope(req.Target, user.Scopes) {
		return errors.New("目标路径不在授权范围内")
	}
	if req.Team != "" && user.Team != "" && !strings.EqualFold(req.Team, user.Team) && req.OwnerID != user.ID {
		return errors.New("该任务属于其他团队")
	}
	if req.Permission == PermApprovalDecide {
		need := clearanceFor(req.Severity)
		if clearanceRank(user.Clearance) < clearanceRank(need) {
			return errors.New("签收该级别的发现需要" + ClearanceName(need) + "许可，当前是" + ClearanceName(user.Clearance))
		}
	}
	if req.Permission == PermCampaignRun && req.OwnerID != "" && req.OwnerID != user.ID {
		if user.Team == "" || !strings.EqualFold(user.Team, req.Team) {
			return errors.New("只能推进自己或同团队的验证步骤")
		}
	}
	return nil
}

func clearanceFor(severity string) string {
	switch severity {
	case "critical":
		return ClearancePrivileged
	case "high":
		return ClearanceElevated
	default:
		return ClearanceStandard
	}
}

func clearanceRank(c string) int {
	switch c {
	case ClearancePrivileged:
		return 3
	case ClearanceElevated:
		return 2
	default:
		return 1
	}
}

func inScope(target string, scopes []string) bool {
	target = filepath.Clean(target)
	for _, scope := range scopes {
		scope = filepath.Clean(strings.TrimSpace(scope))
		if scope == "" || scope == "." {
			continue
		}
		if strings.EqualFold(target, scope) {
			return true
		}
		sep := string(os.PathSeparator)
		prefix := scope
		if !strings.HasSuffix(prefix, sep) {
			prefix += sep
		}
		if strings.HasPrefix(strings.ToLower(target), strings.ToLower(prefix)) {
			return true
		}
	}
	return false
}
