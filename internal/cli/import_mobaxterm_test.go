package cli

import (
	"strings"
	"testing"
)

const mxtSessions = "[Bookmarks]\r\nSubRep=\r\nImgNum=42\r\nweb1=#109#0%web.example%22%deploy%%-1%-1%%%%%0%0%0%%%-1%0%0%0%%1080%%0%0%1#MobaFont%10%0%0%-1%15%236,236,236%30,30,30%180,180,192%0%-1%0%%xterm%-1%-1%_Std_Colors_0_%80%24%0%1%-1%<none>%%0%0%-1#0# #-1\r\nrouter=#98#1%192.168.1.1%23%%%2%%%%%0%0%%1080%#MobaFont#0# #-1\r\n\r\n[Bookmarks_1]\r\nSubRep=Prod\\DB\r\nImgNum=41\r\ndb1=#109#0%10.0.0.9%2222%ops%%-1%-1%%%%%0%0%0%%%-1%0%0%0%%1080%%0%0%1#MobaFont#0# #-1\r\n"

// MobaXterm's exported sessions: SSH ones (type 109) become servers, with
// their folder as a group; a telnet session is listed.
func TestImportMobaXterm(t *testing.T) {
	p, err := importMobaXterm(tcl, writeTemp(t, "sessions.mxtsessions", mxtSessions))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Hosts) != 2 {
		t.Fatalf("hosts %+v notes %v", p.Hosts, p.Notes)
	}
	var web, db = p.Hosts[0], p.Hosts[1]
	if web.Address == "10.0.0.9" {
		web, db = db, web
	}
	if web.Address != "web.example" || web.User != "deploy" || web.Port != 0 || len(web.Groups) != 0 {
		t.Errorf("web %+v", web)
	}
	if db.Address != "10.0.0.9" || db.User != "ops" || db.Port != 2222 || len(db.Groups) != 1 || db.Groups[0] != "prod-db" {
		t.Errorf("db %+v", db)
	}
	if !strings.Contains(strings.Join(p.Notes, "\n"), "router: not an SSH session") {
		t.Errorf("notes %v", p.Notes)
	}
}

// What MobaXterm's file may hold besides sessions, and what is said about
// it: only [Bookmarks...] sections are read (SubRep and ImgNum are not
// sessions); a session with no host (or too few fields) is listed; a file
// with no session says how to export one, and one with sessions does not;
// a folder name is cut to a group name of 63 characters.
func TestImportMobaXtermShapes(t *testing.T) {
	const ssh = "#109#0%web.example%22%deploy%%-1%-1%%%%%0%0%0%%%-1%0%0%0%%1080%%0%0%1#MobaFont#0# #-1"
	hosts := func(p *importPlan) []string {
		var s []string
		for _, h := range p.Hosts {
			s = append(s, h.Name+"="+h.Address)
		}
		return s
	}
	t.Run("sessions have no note about missing sessions", func(t *testing.T) {
		p, err := importMobaXterm(tcl, writeTemp(t, "s.mxtsessions", mxtSessions))
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Notes) != 1 || !strings.HasPrefix(p.Notes[0], "router: not an SSH session") {
			t.Errorf("notes %q", p.Notes)
		}
	})
	t.Run("no sessions", func(t *testing.T) {
		for name, text := range map[string]string{
			"empty":         "",
			"only settings": "[Bookmarks]\r\nSubRep=Prod\r\nImgNum=42\r\n",
		} {
			p, err := importMobaXterm(tcl, writeTemp(t, "s.mxtsessions", text))
			if err != nil || len(p.Hosts) != 0 || len(p.Notes) != 1 || !strings.Contains(p.Notes[0], "no MobaXterm sessions") {
				t.Errorf("%s: %v %+v", name, err, p)
			}
		}
	})
	t.Run("other sections", func(t *testing.T) {
		p, err := importMobaXterm(tcl, writeTemp(t, "s.mxtsessions", "[Misc]\r\nx="+ssh+"\r\n\r\n[bookmarks_2]\r\nweb1="+ssh+"\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		if got := hosts(p); len(got) != 1 || got[0] != "web1=web.example" || len(p.Notes) != 0 {
			t.Errorf("hosts %q notes %q", got, p.Notes)
		}
	})
	t.Run("no host", func(t *testing.T) {
		p, err := importMobaXterm(tcl, writeTemp(t, "s.mxtsessions", "[Bookmarks]\r\nblank=#109#0%%22%u%\r\nshort=#109#0%host\r\nspaces=#109#0% %22%u%\r\n"))
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Hosts) != 0 {
			t.Errorf("hosts %+v", p.Hosts)
		}
		for _, l := range []string{"blank", "short", "spaces"} {
			want := l + ": no host in the session"
			found := false
			for _, n := range p.Notes {
				found = found || n == want
			}
			if !found {
				t.Errorf("notes lack %q: %q", want, p.Notes)
			}
		}
	})
	t.Run("long folder name", func(t *testing.T) {
		folder := strings.Repeat("A", 70)
		p, err := importMobaXterm(tcl, writeTemp(t, "s.mxtsessions", "[Bookmarks_1]\r\nSubRep="+folder+"\r\nweb1="+ssh+"\r\n"))
		if err != nil || len(p.Hosts) != 1 {
			t.Fatalf("%v %+v", err, p)
		}
		if g := p.Hosts[0].Groups; len(g) != 1 || g[0] != strings.Repeat("a", 63) {
			t.Errorf("groups %q", g)
		}
	})
}
