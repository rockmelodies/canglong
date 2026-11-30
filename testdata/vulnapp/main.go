package main

import (
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"fmt"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
)

var apiKey = "sk-live-this-is-a-demo-secret-value"

func main() {
	http.HandleFunc("/q", queryUser)
	http.HandleFunc("/run", runCmd)
	http.HandleFunc("/file", readFile)
	http.HandleFunc("/fetch", fetch)
	http.HandleFunc("/save", save)
	http.HandleFunc("/jump", jump)
	_ = hashToken("x")
	_ = client()
	_ = token()
	http.ListenAndServe(":8080", nil)
}

func queryUser(w http.ResponseWriter, r *http.Request) {
	db, _ := sql.Open("sqlite3", "app.db")
	name := r.URL.Query().Get("name")
	q := fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name)
	db.Query(q)
}

func runCmd(w http.ResponseWriter, r *http.Request) {
	cmd := r.FormValue("cmd")
	exec.Command("sh", "-c", cmd).Run()
}

func readFile(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Query().Get("path")
	os.ReadFile(p)
}

func fetch(w http.ResponseWriter, r *http.Request) {
	u := r.FormValue("url")
	http.Get(u)
}

func save(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	body := r.FormValue("body")
	os.WriteFile(name, []byte(body), 0777)
}

func jump(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.FormValue("next"), 302)
}

func hashToken(s string) [16]byte {
	return md5.Sum([]byte(s))
}

func client() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
}

func token() string {
	return fmt.Sprintf("%d", rand.Int())
}
