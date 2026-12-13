package repo

import (
	"database/sql"
	"net/http"
)

// FindByFilter 使用占位符。对照快照不应再出现已确认的动态查询告警。
func FindByFilter(w http.ResponseWriter, r *http.Request) {
	db, _ := sql.Open("mysql", "local")
	q := r.URL.Query().Get("q")
	_, _ = db.Query("SELECT * FROM users WHERE name = ?", q)
	_, _ = w.Write([]byte("ok"))
}
