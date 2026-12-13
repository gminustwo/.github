#!/usr/bin/env python3
"""Removes comments that pass malware off as a fix, and stars out foul language.

The malware spam all works the same way: "I had the exact same problem, this fixed it completely. Open PowerShell and paste
this", then a line that downloads a script from a hidden address and runs it. What happens to a post by someone who
isn't part of the project:

  sure     it has a command that downloads and runs something  -> comment deleted, one warning posted in the thread
  quoted   the same, but only in a quote of someone else       -> the command is cut out, the rest stays
  likely   it tells people to open a shell and paste something,
           pipes a download into a shell, or links an archive
           with a password                                     -> comment hidden as spam (Unhide brings it back)

An issue or a discussion can't be deleted from here: "sure" cuts the command out of it, "likely" leaves it alone.

Foul language is starred out (s***) and the rest of the post stays, titles too; a comment with a slur is also hidden as
abuse. Code blocks, links and @names are left as they are, and so are mild words (damn, crap, ass).

Every action goes into the run's summary, with the commands cut out. Nothing from a post is ever run, or put in a shell.

  comment_filter.py event    the post in GITHUB_EVENT_PATH
  comment_filter.py sweep    every post already in GITHUB_REPOSITORY
With DRY_RUN=true it only says what it would do.
"""
import html
import json
import os
import re
import subprocess
import sys
import unicodedata
from datetime import datetime, timedelta, timezone

MARK = "<!-- comment-filter -->"
BOT = {"github-actions", "github-actions[bot]"}
CUT = "**[command removed: it downloads and runs malware]**"
TRUSTED = {"OWNER", "MEMBER", "COLLABORATOR", "CONTRIBUTOR"}
DRY = os.environ.get("DRY_RUN", "").lower() == "true"

# ---------------------------------------------------------------------------------------------------- what is it?

GET = (r"(?:\birm\b|\biwr\b|\binvoke-(?:restmethod|webrequest)\b|\bcurl\b|\bwget\b|\bdownload(?:string|file|data)\b|"
       r"\bwebclient\b|\bhttpclient\b|\bstart-bitstransfer\b|\bxmlhttp\b|\bwinhttp\b)")
RUN = r"(?:\biex\b|\binvoke-expression\b|\[scriptblock\]::create)"
SHELL = r"(?:ba|z|da|k|fi)?sh\b"

SURE = [(name, re.compile(rule, re.I)) for name, rule in (
    ("runs a download (iex + irm)", RUN + r"[\s(&\"'$@{]{1,12}[^\n]{0,60}?" + GET),
    ("runs a download (irm | iex)", GET + r"[^\n]{0,300}?[|;]\s*(?:&\s*)?\(?\s*" + RUN),
    ("runs a download (& irm)", r"&\s*\(+\s*" + GET),
    ("downloads from a disguised address", GET + r"[^\n]{0,40}?[\"'][^\"'\n]*\{\d\}[^\"'\n]*[\"']\s*-f\b"),
    ("encoded PowerShell command", r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,200}?\s-e(?:c|nc\w*|ncodedcommand)?\s+[\"']?[a-z0-9+/=]{16,}"),
    ("decodes and runs a command", r"frombase64string\s*\(|base64\s+(?:-d|-D|--decode)\b[^\n]{0,80}\|\s*(?:sudo\s+)?" + SHELL),
    ("Windows tool that runs a download",
     r"\bmshta(?:\.exe)?\s+[\"']?(?:https?:|vbscript:|javascript:)|\bregsvr32\b[^\n]{0,80}https?:|"
     r"\brundll32\b[^\n]{0,80}(?:https?:|javascript:)|\bmsiexec\b[^\n]{0,60}\s/(?:i|package)\s*[\"']?https?:|"
     r"\bcertutil\b[^\n]{0,60}-urlcache|\bbitsadmin\b[^\n]{0,60}/transfer"),
)]
LIKELY = [(name, re.compile(rule, re.I | re.S)) for name, rule in (
    ("pipes a download into a shell",
     r"\b(?:curl|wget)\b[^\n|]{0,300}\|\s*(?:sudo\s+)?" + SHELL + r"|\b" + SHELL + r"[^\n]{0,20}[<$]\(\s*(?:curl|wget)\b"),
    ("tells people to open a shell and paste",
     r"\b(?:open|start|launch|run|press|hit)\b[^\n.]{0,40}(?:\bpowershell\b|\bpwsh\b|\bcommand prompt\b|\bcmd\b|\bterminal\b|"
     r"\brun (?:box|dialog|window)\b|\bwin(?:dows)?(?: key)?\s*\+\s*[rx]\b).{0,120}?\bpaste\b"),
    ("archive with a password",
     r"(?:https?://(?!github\.com/user-attachments/)|\.(?:zip|rar|7z)\b).{0,400}?\bpass(?:word|code)?\s*(?:is\b|[:=])\s*\S"),
)]


SLURS = re.compile(r"\b(?:n[i1!]+gg+(?:er|a|uh)s?|fagg+[oi]ts?|gooks?|trann(?:y|ies)|wetbacks?)\b", re.I)
SWEARS = re.compile(r"\b(?:" + "|".join((
    # "shit" only as a word of its own: Yoshitaka, Matsushita
    r"\w*fu+c+k+\w*|f[\W_]u[\W_]c[\W_]k(?:ing|er|ed)?|ph+u+ck+\w*|fuk(?:ing?|er)s?",
    r"(?:bull|horse|dip|ape|bat|dog)?sh[i1!]+t+(?:e|s|y|ty|tier|tiest|ting|ted|heads?|shows?|holes?|loads?|storms?|post\w*)?",
    r"b[i1!]+tch(?:es|y|ing|ed|in)?|cunts?|(?:ass|arse)[- ]?holes?|(?:dumb|jack)ass(?:es)?|dick(?:head|wad|face)s?|cocksuck\w*",
    r"puss(?:y|ies)|twats?|wank(?:ers?|ing)?|whores?|slut(?:s|ty)?|bastards?|retarded|fags?",
    r"putas?|mierdas?|pendej[oa]s?|gilipollas|joder|coño|cabr[oó]n(?:es)?|caralho|porra|merdas?|foda-se",       # Spanish, Portuguese
    r"merdes?|putain|connards?|connasses?|encul[ée]s?|salopes?|cazzo|vaffanculo|stronz[oi]|kurwa",              # French, Italian, Polish
    r"schei(?:ß|ss)e?\w*|arschl(?:och|öcher)|fotzen?|hurens(?:ohn|öhne)|wichser|бля(?:дь|ть)?|сука|хуй\w*|пизд\w*",  # German, Russian
)) + r")\b", re.I)
KEEP = re.compile(r"```.*?(?:```|\Z)|~~~.*?(?:~~~|\Z)|`[^`\n]+`|https?://\S+|\]\([^)\s]{0,500}\)|<[^<>\n]+>|(?<!\w)@[\w-]+", re.S)


def mask(text, star="\\*"):
    """The text with foul words starred out, outside code, links and names. A title isn't Markdown: star="*"."""
    def stars(part):
        for rule in (SLURS, SWEARS):
            part = rule.sub(lambda m: m.group()[0] + star * (len(m.group()) - 1), part)
        return part
    out, at = [], 0
    for m in KEEP.finditer(text):
        out += [stars(text[at:m.start()]), m.group()]
        at = m.end()
    return "".join(out) + stars(text[at:])


def plain(text):
    """The text with the usual disguises taken off: HTML, lookalike and invisible letters, escapes, joined strings."""
    text = re.sub(r"</?[a-z][^<>]*>", "", text, flags=re.I)
    text = unicodedata.normalize("NFKC", html.unescape(text))
    text = "".join(c for c in text if unicodedata.category(c) != "Cf").replace("\r", "")
    text = re.sub(r"(?<=\w)[`^](?=\w)", "", text)           # i`ex, i^ex
    text = re.sub(r"([\"'])\s*\+\s*[\"']", "", text)         # 'i'+'ex'
    text = re.sub(r"(?<=[\w)])[\"'](?=\w)|(?<=\w)[\"']{2}", "", text)  # i"e"x, i''ex
    return text.replace("`", " ").replace("**", "")


def match(rules, text):
    """The name of the first rule that fits. HTML comments count as text too: in a code block they show."""
    views = {plain(text), plain(re.sub(r"<!--.{0,300}?-->", "", text, flags=re.S))}
    return next((name for name, rule in rules if any(rule.search(v) for v in views)), None)


def is_quote(line):
    return line.lstrip().startswith(">")


def judge(body):
    """(verdict, reason): verdict is "sure", "quoted", "likely" or None."""
    reason = match(SURE, re.sub(r"(?m)^[ \t]*(?:>[ \t]?)+", "", body))
    own = "\n".join(x for x in body.split("\n") if not is_quote(x))
    if reason:
        return ("sure" if match(SURE, own) else "quoted"), reason
    reason = match(LIKELY, own)
    return ("likely", reason) if reason else (None, None)


def cut(body):
    """The post without the lines that hold a command. If a command spans lines, nothing of the post is kept."""
    out = []
    for line in body.split("\n"):
        quote = re.match(r"[ \t]*(?:>[ \t]?)*", line).group()
        out.append(quote + CUT if match(SURE, line[len(quote):]) else line)
    out = "\n".join(out)
    return out if judge(out)[0] not in ("sure", "quoted") else CUT


# ------------------------------------------------------------------------------------------------------- GitHub

def graphql(query, **values):
    r = subprocess.run(["gh", "api", "graphql", "--input", "-"], input=json.dumps({"query": query, "variables": values}),
                       capture_output=True, text=True, encoding="utf-8")
    try:
        answer = json.loads(r.stdout)
    except ValueError:
        answer = {}
    if r.returncode or answer.get("errors"):
        raise RuntimeError("GitHub refused: " + (str(answer.get("errors") or r.stderr))[:500])
    return answer["data"]


def change(name, fields, **values):
    """One GraphQL mutation with the given input."""
    kind = name[0].upper() + name[1:] + "Input"
    graphql(f"mutation($i:{kind}!){{{name}(input:$i){{clientMutationId}}}}", i=dict(values, **fields))


def warning(repo):
    return f"""{MARK}
**A comment was removed here automatically.** It told people to run a command that downloads a program from the internet and runs it. That is how malware gets passed off as a fix.

**Don't run it**, even if it reached you by email. If you already did: disconnect that PC from the internet, change your passwords from another device (your email first), and run a Microsoft Defender Offline scan (Windows Security > Virus & threat protection > Scan options).

Fixes come only as new versions, through the launcher or the [Releases page](https://github.com/{repo}/releases). If your comment was removed by mistake, please post it again without the command."""


def warn(post, repo):
    """One warning in the thread, unless the last one is less than a day old."""
    part = "comments(last:50){nodes{body createdAt author{login}}}"
    thread = graphql(f"query($id:ID!){{node(id:$id){{...on Issue{{{part}}}...on PullRequest{{{part}}}...on Discussion{{{part}}}}}}}",
                     id=post["thread"])["node"]
    day_ago = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    if any(MARK in c["body"] and (c["author"] or {}).get("login") in BOT and c["createdAt"] > day_ago for c in thread["comments"]["nodes"]):
        return
    if post["kind"].startswith("discussion"):
        change("addDiscussionComment", {"discussionId": post["thread"], "body": warning(repo)})
    else:
        change("addComment", {"subjectId": post["thread"], "body": warning(repo)})


EDIT = {"issue": ("updateIssue", "id"), "issue comment": ("updateIssueComment", "id"),
        "discussion": ("updateDiscussion", "discussionId"), "discussion comment": ("updateDiscussionComment", "commentId")}


def handle(post, repo):
    """Judges one post and acts on it. Returns the line for the summary, or None."""
    if post["assoc"] in TRUSTED or post["login"] in BOT:
        return None
    old, title, done = post["body"], post["title"], []
    verdict, reason = judge(old)
    comment = post["kind"].endswith("comment")
    if verdict == "sure" and comment:
        done.append(f"deleted ({reason})")
        if not DRY:
            change("deleteIssueComment" if post["kind"] == "issue comment" else "deleteDiscussionComment", {"id": post["id"]})
            warn(post, repo)
    else:
        new = old
        if verdict in ("sure", "quoted"):
            new = cut(new)
            done.append(f"command cut out ({reason})")
        clean, clean_title = mask(new), mask(title, "*")
        if (clean, clean_title) != (new, title):
            done.append("foul language starred out")
        if (clean, clean_title) != (old, title) and not DRY:
            name, key = EDIT[post["kind"]]
            change(name, {key: post["id"], "body": clean} | ({"title": clean_title} if clean_title != title else {}))
        hide = "ABUSE" if SLURS.search(plain(old)) else "SPAM" if verdict == "likely" else None
        if hide and comment:
            done.append("hidden as abuse (slur)" if hide == "ABUSE" else f"hidden as spam ({reason})")
            if not DRY:
                change("minimizeComment", {"subjectId": post["id"], "classifier": hide})
    if not done:
        return None
    text = re.sub(r"https?://", "", " ".join(mask(cut(old), "*").split()))[:300].replace("`", "'")
    return f"- {'(dry run) ' if DRY else ''}{post['kind']} by `{post['login']}`: {', '.join(done)}. {post['url']}\n\n  `{text}`"


def from_event():
    with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as f:
        event = json.load(f)
    thread = event.get("issue") or event.get("discussion")
    post = event.get("comment") or thread
    kind = ("issue" if "issue" in event else "discussion") + (" comment" if "comment" in event else "")
    yield dict(kind=kind, id=post["node_id"], thread=thread["node_id"], body=post.get("body") or "", title=post.get("title") or "", url=post["html_url"],
               assoc=post.get("author_association"), login=(post.get("user") or {}).get("login", "ghost"))


def from_repo(repo):
    owner, name = repo.split("/")
    post = "id url body authorAssociation author{login}"
    more = {"issues": f"comments(first:100){{nodes{{{post}}}}}", "pullRequests": f"comments(first:100){{nodes{{{post}}}}}",
            "discussions": f"comments(first:40){{nodes{{{post} replies(first:40){{nodes{{{post}}}}}}}}}"}
    for what, comments in more.items():
        after = None
        while True:
            page = graphql(f"query($o:String!,$n:String!,$a:String){{repository(owner:$o,name:$n){{{what}(first:25,after:$a)"
                           f"{{pageInfo{{hasNextPage endCursor}}nodes{{title {post} {comments}}}}}}}}}", o=owner, n=name, a=after)["repository"][what]
            for t in page["nodes"]:
                kind = "discussion" if what == "discussions" else "issue"
                found = [] if what == "pullRequests" else [(kind, t)]
                for c in t["comments"]["nodes"]:
                    found += [(kind + " comment", x) for x in [c] + c.get("replies", {"nodes": []})["nodes"]]
                for k, x in found:
                    yield dict(kind=k, id=x["id"], thread=t["id"], body=x["body"], title=x.get("title") or "", url=x["url"], assoc=x["authorAssociation"],
                               login=(x["author"] or {}).get("login", "ghost"))
            if not page["pageInfo"]["hasNextPage"]:
                break
            after = page["pageInfo"]["endCursor"]


def main():
    repo = os.environ["GITHUB_REPOSITORY"]
    posts = list(from_repo(repo)) if sys.argv[1:] == ["sweep"] else from_event()
    lines, failed, seen = [], False, 0
    for post in posts:
        seen += 1
        try:
            line = handle(post, repo)
        except RuntimeError as e:  # the rest still gets its turn, and the run shows as failed
            line, failed = f"- **Failed** on {post['url']}: {e}", True
        if line:
            lines.append(line)
    report = "\n".join(lines) or f"Nothing to remove ({seen} checked)."
    print(report)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write("## Comment filter\n\n" + report + "\n")
    sys.exit(failed)


if __name__ == "__main__":
    main()
