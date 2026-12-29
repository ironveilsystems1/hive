#!/usr/bin/env python3
"""diagrams.py: every architecture diagram, drawn from the descriptions below.

    python3 tools/diagrams.py            write docs/diagrams/*.svg and the text beside each
    python3 tools/diagrams.py --check    fail if a committed file differs (run by the test suite)

How they are drawn is in tools/draw.py. The steps are written out in words wherever a
diagram is used, between <!-- diagram:NAME --> marks.
"""
import pathlib, sys
sys.dont_write_bytecode = True; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from draw import D, run  # noqa: E402

ALL = []
def new(*a): d = D(*a); ALL.append(d); return d

# 1 ─ many sites (the same picture is in WASP)
d = new("hive", "Many sites on one page", "WASP Hive looks and cannot touch")
for i in range(3): d.node(f"v{i}", 50, 140 + i * 156, 270, 112, f"Site {i + 1}", "opens every connection itself", "`report    every 15 minutes`", "`attacks   every 2 minutes`")
d.group(520, 120, 420, 490, "THE HIVE", "its own small VM"); d.node("web", 550, 190, 360, 92, "Receives, checks, shows", "a token is good for one site's", "own reports, and no other's"); d.node("db", 550, 330, 360, 92, "Reports, attacks, users, library", "tokens kept as hashes, attacks a year"); d.node("cmp", 550, 470, 360, 92, "Compared with", "what every site should have")
d.node("you", 1010, 190, 220, 92, "Your team", "password and", "two-factor"); d.node("st", 1010, 450, 220, 92, "Silent for 45 min", "shown as stale,", "whatever it last said", tone="gold")
for i in range(3): d.edge(f"r{i}", f"v{i}.r", "web.l", "" if i != 1 else "one way", tb=.25 + i * .25, mid=480 - i * 26, at=.2 if i == 1 else .5, dy=-8)
d.edge("s", "web.b", "db.t"); d.edge("c", "cmp.t", "db.b"); d.edge("u", "you.l", "web.r"); d.edge("z", "db.r", "st.l", dash=True); d.e["no"] = ([(550, 262), (500, 262), (500, 630), (185, 630), (185, 564)], "no way back", True, .6, 5)
d.step("Each site sends its own report, over a connection it opens", "amber", "v0 v1 v2 web", "r0 r1 r2"); d.step("New attacks follow every two minutes, and are kept for a year", "red", "v1 web db", "r1 s"); d.step("The Hive compares each site with what it should be", "blue", "db cmp", "c"); d.step("Your team sees every site on one page", "green", "you web", "u"); d.step("A site that goes quiet is shown as stale, not as healthy", "gold", "db st", "z"); d.step("It holds no key to any site: break in, and you still cannot change one", "red", "web", "no", True)

# 2 ─ a paid plugin, from the vendor to the site (the same picture is in WASP)
d = new("library", "A paid plugin's way to a site", "your signature, checked by the site")
d.group(36, 112, 290, 500, "YOUR COMPUTER"); d.group(366, 112, 290, 500, "THE HIVE", "keeps it, vouches for nothing"); d.group(696, 112, 548, 500, "THE SITE'S VM", "trusts your key, not the Hive")
d.node("zip", 56, 176, 250, 84, "The vendor's zip", "from your account there"); d.node("sig", 56, 320, 250, 92, "You sign it", "with minisign and a key", "that never leaves here"); d.node("code", 56, 480, 250, 92, "A new code", "from your authenticator,", "for each batch")
d.node("chk", 386, 176, 250, 92, "Looked at", "one theme or plugin, no path", "that leads outside it"); d.node("lib", 386, 400, 250, 92, "The library", "the zip and its signature,", "for all sites or some")
d.node("ask", 716, 176, 240, 92, "Somebody asks", "`wasp-library.sh`", "`install NAME`"); d.node("ver", 716, 330, 240, 92, "Signature good?", "against the key you", "gave this VM"); d.node("mal", 716, 484, 240, 92, "Malware rules", "and not older than", "what is here")
d.node("no", 984, 330, 240, 92, "Refused", "nothing is installed", tone="red"); d.node("in", 984, 484, 240, 92, "Installed", "if the site stops answering,", "the old one goes back", tone="green")
d.edge("a", "zip.b", "sig.t"); d.edge("b", "sig.r", "chk.l", mid=346); d.edge("c", "code.r", "chk.l", tb=.8, mid=356, dash=True); d.edge("e", "chk.b", "lib.t"); d.edge("f", "ask.l", "lib.r", "asks", mid=676, tb=.35, at=.62, dy=5); d.edge("g", "lib.r", "ver.l", tb=.6, ta=.75, mid=686); d.edge("n", "ver.r", "no.l"); d.edge("h", "ver.b", "mal.t"); d.edge("i", "mal.r", "in.l")
d.step("You download it from the vendor, and sign it on your own computer", "amber", "zip sig", "a"); d.step("The Hive takes it only with a new code from your authenticator", "blue", "code chk lib", "b c e"); d.step("The site asks for it. The Hive cannot push anything to a site", "amber", "ask lib", "f"); d.step("The site checks your signature itself", "green", "lib ver", "g"); d.step("Changed on the way, or on the Hive: refused", "red", "ver no", "n", True); d.step("Then the malware rules, and only then is it installed", "green", "mal in", "h i")

# 3 ─ when something is broken into
d = new("breach", "What a break-in reaches", "one site, or the Hive itself"); d.sides = ("A site broken into", "The Hive broken into")
d.group(36, 100, 594, 556, "ONE SITE IS BROKEN INTO", "it has that VM's token", "red"); d.group(650, 100, 594, 556, "THE HIVE IS BROKEN INTO", "it has the database and the files", "red")
d.node("s", 56, 164, 220, 84, "The hacked site", "root on its VM", tone="red"); d.node("own", 376, 164, 234, 84, "Its own row", "it can say it is healthy"); d.node("lim", 376, 280, 234, 84, "Endless reports", "10 MB a day, then refused"); d.node("oth", 376, 396, 234, 84, "Another site's row", "the token names the row"); d.node("wz", 56, 396, 220, 84, "Wazuh, and silence", "harder to fake than a report"); d.node("al", 56, 530, 554, 84, "The page", "stale after 45 minutes; the audit log names a VM that hits its limit", tone="gold")
d.node("h", 670, 164, 220, 84, "The hacked Hive", "root on its VM", tone="red"); d.node("see", 990, 164, 234, 84, "What it knows", "each site's weak spots"); d.node("site", 990, 280, 234, 84, "A site's VM", "no key, no way in"); d.node("file", 990, 396, 234, 84, "A changed plugin", "your signature fails: refused"); d.node("pin", 670, 396, 220, 84, "Another machine", "in its place: wrong key"); d.node("st", 670, 530, 554, 84, "The sites", "go on as before, and keep their own alerts", tone="green")
d.edge("a1", "s.r", "own.l"); d.edge("a2", "s.r", "lim.l", mid=336); d.edge("a3", "s.r", "oth.l", mid=316); d.edge("a4", "s.b", "wz.t", dash=True); d.edge("a5", "wz.b", "al.t", tb=110 / 554)
d.edge("b1", "h.r", "see.l"); d.edge("b2", "h.r", "site.l", mid=950); d.edge("b3", "h.r", "file.l", mid=930); d.edge("b4", "h.b", "pin.t", dash=True); d.edge("b5", "site.r", "st.r", dash=True)
d.e["b5"] = ([(1224, 322), (1236, 322), (1236, 510), (1100, 510), (1100, 530)], "", True, .5, 0)
d.both(("It can lie about itself", "red", "s own", "a1", False), ("It can read each site's weak spots", "red", "h see", "b1", False))
d.both(("It cannot fill the disk", "green", "lim", "a2", True), ("It cannot get into a site", "green", "site", "b2", True))
d.both(("It cannot write for another site", "green", "oth", "a3", True), ("It cannot slip a site a changed plugin", "green", "file", "b3", True))
d.both(("Wazuh, and silence, give it away", "gold", "wz al", "a4 a5", False), ("The sites go on, and warn you themselves", "green", "site st", "b5", False))

# 4 ─ a link that changed hands (the same picture is in WASP)
d = new("links", "A link that changed hands", "nothing on your site changed")
d.group(36, 112, 560, 270, "WHAT HAPPENS", "", "red"); d.group(36, 410, 1208, 220, "WHAT WASP ASKS, EVERY DAY", "where does each link lead now?", "green"); d.group(640, 112, 604, 270, "WHAT EVERYBODY SEES")
d.node("ch", 60, 160, 230, 84, "stmarys.example", "the church down the road"); d.node("lap", 60, 276, 230, 84, "Not renewed", "the name is free again"); d.node("buy", 340, 276, 230, 84, "Bought", "for the links to it", tone="red"); d.node("cas", 340, 160, 230, 84, "Casino, or worse", "at the same address", tone="red")
d.node("pg", 664, 160, 250, 92, "The school's page", "\"Our community\", with a link", "that says St Mary's Church"); d.node("kid", 970, 160, 250, 92, "A pupil clicks it", "from a page the school", "vouches for"); d.node("scan", 664, 280, 556, 80, "A scan of the site", "finds nothing: the page is as it was, and the name still looks fine", tone="gold")
d.node("dns", 60, 490, 262, 112, "DNS", "adult or malware? still there?", "with a domain seller?", "`no Hive needed`"); d.node("hv", 356, 490, 262, 112, "Registry and page", "a new owner? on sale?", "gambling words?", "`by the Hive`"); d.node("ml", 652, 490, 262, 112, "An email", "the page, the words,", "and why"); d.node("fix", 948, 490, 272, 112, "Link out, words stay", "`wp-links.sh clean`", "`--links stmarys.example`", tone="green")
d.edge("a", "pg.l", "ch.r", ta=.3, tb=.3, mid=616); d.e["a"] = ([(664, 188), (616, 188), (616, 148), (175, 148), (175, 160)], "", False, .5, 0)
d.edge("b", "ch.b", "lap.t"); d.edge("c", "lap.r", "buy.l"); d.edge("e", "buy.t", "cas.b"); d.edge("f", "kid.l", "pg.r"); d.e["g"] = ([(1095, 160), (1095, 100), (606, 100), (606, 202), (570, 202)], "", True, .5, 0)
d.edge("s", "pg.b", "scan.t", ta=.5, tb=125 / 556, dash=True); d.edge("h", "dns.r", "hv.l"); d.edge("i", "hv.r", "ml.l"); d.edge("j", "ml.r", "fix.l"); 
d.step("A school's page links to the church down the road", "amber", "pg ch", "a"); d.step("The church lets the name lapse, and somebody buys it for the links", "red", "lap buy", "b c"); d.step("The link still says St Mary's Church. It opens a casino", "red", "kid cas", "f g"); d.step("Nothing on the school's site changed, so a scan of it finds nothing", "gold", "scan", "s", True); d.step("So WASP asks where each link leads now, every day", "green", "dns hv", "h"); d.step("You hear which page and why. The link goes, the words stay", "green", "ml fix", "i j")

# 5 ─ who sees what, and the report (2.11)
d = new("clients", "What a client sees", "its own sites, and nothing else")
d.group(36, 112, 300, 500, "THE SITES", "each belongs to one client"); d.group(400, 112, 440, 500, "THE HIVE", "asks at every request: whose is it?"); d.group(904, 112, 340, 500, "WHO IS LOOKING")
d.node("a", 56, 176, 260, 92, "The dental clinic", "website and booking page", tone="green"); d.node("b", 56, 336, 260, 92, "The law firm", "website and intake form"); d.node("at", 56, 486, 260, 92, "An attack", "sent by whichever server", "saw it first", tone="red")
d.node("sc", 440, 176, 360, 92, "The list of the account", "empty until an administrator", "ticks a client"); d.node("fi", 440, 336, 360, 92, "Only what is on it", "health, flaws, scores, and attacks", "by the site they were aimed at"); d.node("re", 440, 486, 360, 92, "The report", "a month in words and pictures,", "from the same narrowed numbers")
d.node("cl", 924, 176, 300, 92, "The clinic's own sign-in", "password and two-factor", tone="green"); d.node("no", 924, 336, 300, 92, "The law firm's site", "\"no such site\", as for a name", "that never existed", tone="red"); d.node("pdf", 924, 486, 300, 92, "A PDF for the client", "made in your browser,", "sent by you", tone="gold")
d.edge("g", "cl.l", "sc.r"); d.edge("f", "sc.b", "fi.t"); d.edge("s", "a.r", "fi.l", tb=.3, mid=372); d.edge("t", "at.r", "fi.l", tb=.7, mid=386); d.edge("x", "fi.r", "no.l", dash=True); d.edge("r", "fi.b", "re.t"); d.edge("p", "re.r", "pdf.l")
d.step("The clinic signs in. An administrator has ticked what it may see", "green", "cl sc", "g"); d.step("Its own sites are on the page: health, flaws, scores", "amber", "a fi", "f s"); d.step("An attack goes to the client it was aimed at, whoever sent the alert", "red", "at fi", "t"); d.step("It asks for the law firm's site. The answer is the one for a site that does not exist", "red", "fi no", "x", True); d.step("Once a month, the same numbers as a report", "blue", "fi re", "r"); d.step("You save it as a PDF and send it, or the client makes its own", "gold", "re pdf", "p")

def main(): return run(ALL, ["banner-hive"])
if __name__ == "__main__": sys.exit(main())
