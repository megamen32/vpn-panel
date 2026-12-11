package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

type Target struct {
	Name, IP string
	Tags     []string
	Ports    []int
}

func choose(states []int, current int) int {
	if states[current] == 0 {
		return current
	}
	for i, s := range states {
		if s == 1 {
			return i
		}
	}
	return current
}

// An SSH greeting proves the target answered through the candidate path.
func probe(ip string, port int) int {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		return 0
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "CONNECT %s:22 HTTP/1.1\r\nHost: %s:22\r\n\r\n", ip, ip)
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	if err != nil || !strings.Contains(line, " 200 ") {
		return -1
	}
	for {
		line, err = r.ReadString('\n')
		if err != nil {
			return -1
		}
		if line == "\r\n" {
			break
		}
	}
	// HTTP outbounds may wait for client payload before opening the next hop.
	if _, err = fmt.Fprint(c, "SSH-2.0-lane_probe\r\n"); err != nil {
		return -1
	}
	line, err = r.ReadString('\n')
	if err == nil && strings.HasPrefix(line, "SSH-") {
		return 1
	}
	return -1
}
func watch(t Target) {
	current := 0
	failures := make([]int, len(t.Tags))
	for {
		states := make([]int, len(t.Tags))
		done := make(chan int, len(states))
		for i, p := range t.Ports {
			go func(i, p int) { states[i] = probe(t.IP, p); done <- i }(i, p)
		}
		for range states {
			i := <-done
			if states[i] < 0 {
				failures[i]++
				if failures[i] < 2 {
					states[i] = 0
				}
			} else {
				failures[i] = 0
			}
		}
		next := choose(states, current)
		// Reassert after an independent Xray restart.
		cmd := exec.Command("xray", "api", "bo", "--server=127.0.0.1:19841", "-b", t.Name, t.Tags[next])
		if out, err := cmd.CombinedOutput(); err != nil {
			log.Printf("%s override failed: %s", t.Name, out)
		} else {
			current = next
			log.Printf("%s selected=%s probes=%v", t.Name, t.Tags[current], states)
		}
		time.Sleep(10 * time.Second)
	}
}
func main() {
	if os.Getenv("HAOS_TAIL") == "1" {
		go func() { log.Fatal(http.ListenAndServe("127.0.0.1:19842", http.HandlerFunc(serveTail))) }()
	}
	var targets []Target
	b, err := os.ReadFile("/lane/targets.json")
	if err != nil {
		log.Fatal(err)
	}
	if err = json.Unmarshal(b, &targets); err != nil {
		log.Fatal(err)
	}
	for _, t := range targets {
		go watch(t)
	}
	select {}
}
