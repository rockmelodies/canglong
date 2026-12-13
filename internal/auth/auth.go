// Package auth 提供本地账号、会话，以及 RBAC 与 ABAC。
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/canglong/canglong/internal/model"
)

const (
	RoleAdmin    = "admin"
	RoleAuditor  = "auditor"
	RoleReviewer = "reviewer"
	RoleViewer   = "viewer"

	ClearanceStandard   = "standard"
	ClearanceElevated   = "elevated"
	ClearancePrivileged = "privileged"

	PermUserRead         = "user:read"
	PermUserWrite        = "user:write"
	PermEngagementRead   = "engagement:read"
	PermEngagementCreate = "engagement:create"
	PermCampaignRun      = "campaign:run"
	PermApprovalDecide   = "approval:decide"
	PermReportRead       = "report:read"
	PermLLMRead          = "llm:read"
	PermLLMWrite         = "llm:write"
	PermMCPRead          = "mcp:read"
	PermMCPWrite         = "mcp:write"
	PermWorkspaceRead    = "workspace:read"
	PermWorkspaceWrite   = "workspace:write"
	PermKBRead           = "kb:read"
	PermKBWrite          = "kb:write"

	sessionTTL = 24 * time.Hour
	iterations = 80000
)

// Principal 是已经过认证的主体，不含口令。
type Principal struct {
	ID          string   `json:"id"`
	Username    string   `json:"username"`
	DisplayName string   `json:"display_name"`
	Role        string   `json:"role"`
	Team        string   `json:"team,omitempty"`
	Clearance   string   `json:"clearance"`
	Scopes      []string `json:"scopes,omitempty"`
	Disabled    bool     `json:"disabled,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
}

type UserInput struct {
	Username    string
	DisplayName string
	Password    string
	Role        string
	Team        string
	Clearance   string
	Scopes      []string
	Disabled    bool
}

type RoleInfo struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Note        string   `json:"note"`
	Permissions []string `json:"permissions"`
}

type storedUser struct {
	Principal
	Salt      string `json:"salt"`
	Hash      string `json:"hash"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

type storedSession struct {
	Token   string `json:"token"`
	UserID  string `json:"user_id"`
	Expires string `json:"expires"`
}

type fileState struct {
	Users    []storedUser    `json:"users"`
	Sessions []storedSession `json:"sessions"`
}

// Directory 把账号和会话放在一个 JSON 文件里。
type Directory struct {
	path  string
	mu    sync.Mutex
	state fileState
}

func Open(path string) (*Directory, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	d := &Directory{path: path}
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return d, nil
		}
		return nil, err
	}
	if len(b) > 0 {
		if err := json.Unmarshal(b, &d.state); err != nil {
			return nil, err
		}
	}
	return d, nil
}

// Bootstrap 在没有任何用户时创建管理员。传入空口令时生成一次性口令并返回。
func (d *Directory) Bootstrap(password string) (bool, string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.state.Users) > 0 {
		return false, "", nil
	}
	issued := ""
	if strings.TrimSpace(password) == "" {
		var err error
		password, err = randomPassword(12)
		if err != nil {
			return false, "", err
		}
		issued = password
	}
	if _, err := d.createLocked(UserInput{
		Username: "admin", DisplayName: "管理员", Password: password,
		Role: RoleAdmin, Clearance: ClearancePrivileged,
	}); err != nil {
		return false, "", err
	}
	return true, issued, nil
}

func (d *Directory) Login(username, password string) (string, Principal, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	user := d.findByName(username)
	if user == nil || !matchPassword(user, password) {
		if user == nil {
			_, _ = hashPassword(password, []byte("canglong-dummy-salt!!"))
		}
		return "", Principal{}, errors.New("用户名或口令不正确")
	}
	if user.Disabled {
		return "", Principal{}, errors.New("账号已停用")
	}
	token, err := randomToken()
	if err != nil {
		return "", Principal{}, err
	}
	d.state.Sessions = append(d.state.Sessions, storedSession{
		Token: token, UserID: user.ID, Expires: time.Now().Add(sessionTTL).Format(time.RFC3339),
	})
	d.pruneSessionsLocked()
	if err := d.saveLocked(); err != nil {
		return "", Principal{}, err
	}
	return token, publicOf(*user), nil
}

func (d *Directory) Logout(token string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	kept := make([]storedSession, 0, len(d.state.Sessions))
	for _, s := range d.state.Sessions {
		if subtle.ConstantTimeCompare([]byte(s.Token), []byte(token)) != 1 {
			kept = append(kept, s)
		}
	}
	d.state.Sessions = kept
	_ = d.saveLocked()
}

func (d *Directory) Principal(token string) (Principal, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	for _, s := range d.state.Sessions {
		if subtle.ConstantTimeCompare([]byte(s.Token), []byte(token)) != 1 {
			continue
		}
		exp, err := time.Parse(time.RFC3339, s.Expires)
		if err != nil || now.After(exp) {
			return Principal{}, false
		}
		user := d.findByID(s.UserID)
		if user == nil || user.Disabled {
			return Principal{}, false
		}
		return publicOf(*user), true
	}
	return Principal{}, false
}

func (d *Directory) List() []Principal {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]Principal, 0, len(d.state.Users))
	for _, u := range d.state.Users {
		out = append(out, publicOf(u))
	}
	return out
}

func (d *Directory) Create(in UserInput) (Principal, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.createLocked(in)
}

func (d *Directory) Update(id string, in UserInput, keepPassword bool) (Principal, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	user := d.findByID(id)
	if user == nil {
		return Principal{}, os.ErrNotExist
	}
	nextRole := in.Role
	if nextRole == "" {
		nextRole = user.Role
	}
	if !validRole(nextRole) || !validClearance(in.Clearance) {
		return Principal{}, errors.New("角色或许可级别无效")
	}
	if keepPassword {
		in.Password = ""
	}
	if in.Password != "" && len(in.Password) < 8 {
		return Principal{}, errors.New("口令至少 8 位")
	}
	if d.wouldRemoveLastAdmin(user, nextRole, in.Disabled) {
		return Principal{}, errors.New("必须保留一名启用中的管理员")
	}
	user.DisplayName = fallback(in.DisplayName, user.Username)
	user.Role = nextRole
	user.Team = strings.TrimSpace(in.Team)
	user.Clearance = in.Clearance
	user.Scopes = cleanScopes(in.Scopes)
	user.Disabled = in.Disabled
	user.UpdatedAt = model.Now()
	if in.Password != "" {
		salt, hash, err := newHash(in.Password)
		if err != nil {
			return Principal{}, err
		}
		user.Salt, user.Hash = salt, hash
	}
	if err := d.saveLocked(); err != nil {
		return Principal{}, err
	}
	return publicOf(*user), nil
}

func (d *Directory) ChangePassword(id, oldPassword, newPassword string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	user := d.findByID(id)
	if user == nil || !matchPassword(user, oldPassword) {
		return errors.New("原口令不正确")
	}
	if len(newPassword) < 8 {
		return errors.New("口令至少 8 位")
	}
	salt, hash, err := newHash(newPassword)
	if err != nil {
		return err
	}
	user.Salt, user.Hash = salt, hash
	user.UpdatedAt = model.Now()
	return d.saveLocked()
}

func Roles() []RoleInfo {
	return []RoleInfo{
		{ID: RoleAdmin, Name: "管理员", Note: "用户、审计、签收和全部属性检查的豁免", Permissions: permissions(RoleAdmin)},
		{ID: RoleAuditor, Name: "审计员", Note: "发起审计并推进自己或同团队的验证步骤", Permissions: permissions(RoleAuditor)},
		{ID: RoleReviewer, Name: "复核员", Note: "查看结果，并在许可级别足够时签收", Permissions: permissions(RoleReviewer)},
		{ID: RoleViewer, Name: "观察员", Note: "只读查看授权范围内的任务和报告", Permissions: permissions(RoleViewer)},
	}
}

func PolicyLines() []string {
	return []string{
		"路径范围：非管理员如果填写了授权路径，只能访问这些目录前缀下的目标。留空表示不额外限制路径。",
		"团队隔离：用户和任务都填写了团队且不一致，并且不是创建者时，不能查看或修改该任务。",
		"许可级别：签收严重发现需要特权许可，签收高危发现需要提升或特权许可。",
		"步骤归属：推进验证步骤的人必须是创建者、同团队成员，或该任务还没有创建者。",
	}
}

func RoleName(role string) string {
	for _, r := range Roles() {
		if r.ID == role {
			return r.Name
		}
	}
	return role
}

func ClearanceName(c string) string {
	switch c {
	case ClearancePrivileged:
		return "特权"
	case ClearanceElevated:
		return "提升"
	default:
		return "标准"
	}
}

func Has(user Principal, permission string) bool {
	for _, p := range user.Permissions {
		if p == permission {
			return true
		}
	}
	return false
}

func (d *Directory) createLocked(in UserInput) (Principal, error) {
	in.Username = strings.TrimSpace(in.Username)
	if !validUsername(in.Username) {
		return Principal{}, errors.New("用户名需要以字母开头，长度 3 到 32")
	}
	if d.findByName(in.Username) != nil {
		return Principal{}, errors.New("用户名已存在")
	}
	if len(in.Password) < 8 {
		return Principal{}, errors.New("口令至少 8 位")
	}
	if !validRole(in.Role) || !validClearance(in.Clearance) {
		return Principal{}, errors.New("角色或许可级别无效")
	}
	salt, hash, err := newHash(in.Password)
	if err != nil {
		return Principal{}, err
	}
	now := model.Now()
	user := storedUser{
		Principal: Principal{
			ID: model.NewID("usr_"), Username: in.Username, DisplayName: fallback(in.DisplayName, in.Username),
			Role: in.Role, Team: strings.TrimSpace(in.Team), Clearance: in.Clearance, Scopes: cleanScopes(in.Scopes),
		},
		Salt: salt, Hash: hash, CreatedAt: now, UpdatedAt: now,
	}
	d.state.Users = append(d.state.Users, user)
	if err := d.saveLocked(); err != nil {
		return Principal{}, err
	}
	return publicOf(user), nil
}

func (d *Directory) wouldRemoveLastAdmin(user *storedUser, nextRole string, disabled bool) bool {
	enabled := 0
	for i := range d.state.Users {
		u := &d.state.Users[i]
		role, off := u.Role, u.Disabled
		if u.ID == user.ID {
			role, off = nextRole, disabled
		}
		if role == RoleAdmin && !off {
			enabled++
		}
	}
	return enabled == 0
}

func (d *Directory) findByName(username string) *storedUser {
	for i := range d.state.Users {
		if strings.EqualFold(d.state.Users[i].Username, strings.TrimSpace(username)) {
			return &d.state.Users[i]
		}
	}
	return nil
}

func (d *Directory) findByID(id string) *storedUser {
	for i := range d.state.Users {
		if d.state.Users[i].ID == id {
			return &d.state.Users[i]
		}
	}
	return nil
}

func (d *Directory) pruneSessionsLocked() {
	now := time.Now()
	kept := make([]storedSession, 0, len(d.state.Sessions))
	for _, s := range d.state.Sessions {
		exp, err := time.Parse(time.RFC3339, s.Expires)
		if err == nil && now.Before(exp) {
			kept = append(kept, s)
		}
	}
	d.state.Sessions = kept
}

func (d *Directory) saveLocked() error {
	b, err := json.MarshalIndent(d.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := d.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	_ = os.Remove(d.path)
	if err := os.Rename(tmp, d.path); err != nil {
		return os.WriteFile(d.path, b, 0o600)
	}
	return nil
}

func publicOf(u storedUser) Principal {
	p := u.Principal
	p.Permissions = permissions(p.Role)
	if p.Scopes == nil {
		p.Scopes = []string{}
	}
	return p
}

func permissions(role string) []string {
	all := []string{PermUserRead, PermUserWrite, PermEngagementRead, PermEngagementCreate, PermCampaignRun, PermApprovalDecide, PermReportRead, PermLLMRead, PermLLMWrite, PermMCPRead, PermMCPWrite, PermWorkspaceRead, PermWorkspaceWrite, PermKBRead, PermKBWrite}
	switch role {
	case RoleAdmin:
		return all
	case RoleAuditor:
		return []string{PermEngagementRead, PermEngagementCreate, PermCampaignRun, PermReportRead, PermLLMRead, PermMCPRead, PermWorkspaceRead, PermWorkspaceWrite, PermKBRead}
	case RoleReviewer:
		return []string{PermEngagementRead, PermApprovalDecide, PermReportRead, PermWorkspaceRead, PermKBRead}
	case RoleViewer:
		return []string{PermEngagementRead, PermReportRead, PermWorkspaceRead, PermKBRead}
	default:
		return nil
	}
}

func validRole(role string) bool {
	switch role {
	case RoleAdmin, RoleAuditor, RoleReviewer, RoleViewer:
		return true
	default:
		return false
	}
}

func validClearance(c string) bool {
	switch c {
	case ClearanceStandard, ClearanceElevated, ClearancePrivileged:
		return true
	default:
		return false
	}
}

func validUsername(name string) bool {
	if len(name) < 3 || len(name) > 32 {
		return false
	}
	for i, r := range name {
		if i == 0 && !unicode.IsLetter(r) {
			return false
		}
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '.' && r != '_' && r != '-' {
			return false
		}
	}
	return true
}

func cleanScopes(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		s = filepath.Clean(s)
		key := strings.ToLower(s)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, s)
	}
	return out
}

func fallback(v, def string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return def
	}
	return v
}

func matchPassword(user *storedUser, password string) bool {
	salt, err := hex.DecodeString(user.Salt)
	if err != nil {
		return false
	}
	got, err := hashPassword(password, salt)
	if err != nil {
		return false
	}
	want, err := hex.DecodeString(user.Hash)
	if err != nil {
		return false
	}
	return hmac.Equal(got, want)
}

func newHash(password string) (string, string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", "", err
	}
	sum, err := hashPassword(password, salt)
	if err != nil {
		return "", "", err
	}
	return hex.EncodeToString(salt), hex.EncodeToString(sum), nil
}

func hashPassword(password string, salt []byte) ([]byte, error) {
	return pbkdf2([]byte(password), salt, iterations, 32), nil
}

func pbkdf2(password, salt []byte, iter, keyLen int) []byte {
	hLen := sha256.Size
	blocks := (keyLen + hLen - 1) / hLen
	out := make([]byte, 0, blocks*hLen)
	for block := 1; block <= blocks; block++ {
		mac := hmac.New(sha256.New, password)
		_, _ = mac.Write(salt)
		var bi [4]byte
		binary.BigEndian.PutUint32(bi[:], uint32(block))
		_, _ = mac.Write(bi[:])
		u := mac.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 2; i <= iter; i++ {
			mac = hmac.New(sha256.New, password)
			_, _ = mac.Write(u)
			u = mac.Sum(nil)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func randomPassword(n int) (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return string(b), nil
}

type principalKey struct{}

func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalKey{}, p)
}

func PrincipalFrom(ctx context.Context) (Principal, bool) {
	p, ok := ctx.Value(principalKey{}).(Principal)
	return p, ok
}
