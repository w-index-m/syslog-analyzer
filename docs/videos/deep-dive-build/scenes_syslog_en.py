# -*- coding: utf-8 -*-
"""Scenes for the syslog video (English). Every number was checked with syslog_story.py."""

SPEAK = [
    ("syslog", "sis-log"), ("AI", "A.I."),
    ("FortiGate", "Forty Gate"), ("Palo Alto", "Pal-oh Alto"),
]

NARRATIONS = [
    ["Network devices and servers write down what happens in short records called syslog.",
     "In this video, we look at how to find signs of an attack in those records, step by step.",
     "All the logs you see were made for this explanation."],

    ["We start with an easy one. The same address fails to log in twelve times in a row.",
     "A single line could just be a typing mistake. A long series suggests password guessing.",
     "This tool raises an alert at five failures within an hour."],

    ["But what if sixty different addresses each fail only once?",
     "Counted by attacker, each one has a single failure, so there is no alert.",
     "Counted by target, sixty different sources are failing on the same server.",
     "The logs are the same. Counting them differently changes what you see.",
     "The reverse also happens. One address tries sixty machines, once each. For that, count how many machines each source has tried."],

    ["Next, look for a success after the failures.",
     "This address failed six times, and then it logged in. The password may have been guessed, so check it right away.",
     "An employee who makes two typing mistakes and then logs in does not trigger an alert."],

    ["In firewall logs, the order of events is the clue.",
     "The firewall detects an attack from outside, but it does not block it.",
     "Two minutes later, the targeted server opens a connection back to the attacker.",
     "On its own, that record is ordinary, permitted traffic. Only together with the earlier line does it look dangerous.",
     "We checked this with logs in both the FortiGate and Palo Alto formats."],

    ["Some logs can't be found by keyword at all.",
     "So the tool groups similar logs into patterns, and reports only a pattern that is new for that device.",
     "In this example, the same scheduled job is logged again and again. Then an unfamiliar line appears.",
     "It is a new user with the same rights as the administrator. The log itself was marked as plain information."],

    ["There are limits to what syslog can tell you.",
     "It does not show the contents of the traffic, or anything the device did not record.",
     "An intruder may also delete the records. It is safer to send logs to another server right away."],

    ["The point is not to read every line. It is to count them, put them in order, and connect them.",
     "None of these checks use AI. You can ask AI for an explanation when you want one.",
     "There will be false alarms, and there will be misses. Always confirm with the original logs.",
     "Thank you for watching."],
]

SCENES = [
    ("Introduction", """
      <div class="eyebrow">Syslog AI Analyzer / NetScore AI</div>
      <h1 class="big">Finding attacks in syslog</h1>
      <div class="sub">Count, order, connect</div>
      <div class="note delay6">All logs shown are synthetic</div>
    """),
    ("Repeated failures", """
      <h1>The same address, again and again</h1>
      <div class="codebox delay1">sshd: <span class="hl">Failed password</span> for root from 203.0.113.50</div>
      <div class="codebox delay2">sshd: <span class="hl">Failed password</span> for root from 203.0.113.50</div>
      <div class="counter delay3">... 12 times</div>
      <div class="pill medium delay5">Possible password guessing</div>
      <div class="sub delay7">Alert at 5 or more failures within an hour</div>
    """),
    ("Count it differently", """
      <h1>60 addresses, one failure each</h1>
      <div class="split">
        <div class="col delay2"><div class="col-label">Counted by attacker</div>
          <div class="chip">198.51.100.1: 1 failure<br>198.51.100.2: 1 failure<br>198.51.100.3: 1 failure</div>
          <div class="pill info delay3">No alert</div></div>
        <div class="col delay4"><div class="col-label">Counted by target</div>
          <div class="chip accent">web-01<br><b>failures from 60 sources</b><br>&nbsp;</div>
          <div class="pill critical delay4">Possible distributed attack</div></div>
      </div>
      <div class="note delay7">One source, 60 machines? Count the machines each source tried</div>
    """),
    ("Success after failure", """
      <h1>A success after the failures</h1>
      <div class="row">
        <div class="chip delay1">203.0.113.50<br><span class="small">6 failures</span></div>
        <div class="arrow delay3">&#8594;</div>
        <div class="chip delay3">Logged in</div>
        <div class="arrow delay4">&#8594;</div>
        <div class="pill critical delay4">Possible break-in</div>
      </div>
      <div class="row">
        <div class="chip delay6">Employee's PC<br><span class="small">2 typing mistakes</span></div>
        <div class="arrow delay6">&#8594;</div>
        <div class="chip delay6">Logged in</div>
        <div class="arrow delay7">&#8594;</div>
        <div class="pill info delay7">No alert</div>
      </div>
    """),
    ("Firewall logs", """
      <h1>Connecting two records</h1>
      <div class="row">
        <div class="chip delay2"><span class="small">10:00 Attack detected, not blocked</span><br>203.0.113.66 &#8594; 10.0.0.20</div>
        <div class="arrow delay3">&#8594;</div>
        <div class="chip accent delay3"><span class="small">10:02 Permitted traffic</span><br>10.0.0.20 &#8594; 203.0.113.66</div>
      </div>
      <div class="alert delay5">Target connected back to the attacker: act now</div>
      <div class="sub delay7">Checked with FortiGate and Palo Alto log formats</div>
    """),
    ("New log patterns", """
      <h1>A pattern this device never logged before</h1>
      <div class="codebox delay3 dim">CRON: (root) CMD (/usr/local/bin/backup.sh)</div>
      <div class="codebox delay3 dim">CRON: (root) CMD (/usr/local/bin/backup.sh)</div>
      <div class="codebox delay5">useradd: new user: name=support2, <span class="hl">UID=0</span></div>
      <div class="pill medium delay6">New pattern</div>
      <div class="note delay7">Reports only after learning 24 hours and 100 logs per device</div>
    """),
    ("What syslog can't show", """
      <h1>What syslog can't show</h1>
      <div class="row">
        <div class="chip delay2">Contents of<br>the traffic</div>
        <div class="chip delay3">Events that were<br>never recorded</div>
        <div class="chip delay5">Records that<br>were deleted</div>
      </div>
      <div class="pill info delay7">Send logs to another server right away</div>
    """),
    ("Summary", """
      <h1 class="big">Count, order, connect</h1>
      <div class="row">
        <div class="chip delay3">Rules and<br>counting decide</div>
        <div class="chip delay4">AI explains,<br>only if you ask</div>
      </div>
      <div class="pill medium delay5">Expect false alarms and misses. Confirm with the original logs</div>
      <div class="sub delay7">github.com/w-index-m/syslog-analyzer</div>
    """),
]
