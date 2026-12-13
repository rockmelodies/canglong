package repo

import (
	"database/sql"
	"fmt"
	"net/http"
)

// FindByFilter 用请求参数拼接查询。这是给回归夹具的缺陷快照。
func FindByFilter(w http.ResponseWriter, r *http.Request) {
	db, _ := sql.Open("mysql", "local")
	q := r.URL.Query().Get("q")
	_, _ = db.Query(fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", q))
	_, _ = w.Write([]byte("ok"))
}
