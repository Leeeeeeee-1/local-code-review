package main

import (
	"crypto/md5"
	"crypto/tls"
	"fmt"
	"html/template"
	"net/http"
	"os/exec"
)

var client = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}

func hash(s string) string {
	h := md5.Sum([]byte(s))
	return fmt.Sprintf("%x", h)
}

func unsafe(w http.ResponseWriter, r *http.Request) {
	w.Write([]byte(template.HTML(r.FormValue("x"))))
}

func runTool(args string) {
	out, _ := exec.Command("sh", "-c", "run "+args).Output()
	fmt.Println(out)
}
