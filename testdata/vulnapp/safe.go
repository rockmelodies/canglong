package main

import (
	"database/sql"
	"os/exec"
)

func safeQuery(db *sql.DB, name string) {
	db.Query("SELECT * FROM users WHERE name = ?", name)
}

func safeCmd() {
	exec.Command("git", "status").Run()
}

func deadSQL(db *sql.DB, name string) {
	db.Query("SELECT " + name)
}
