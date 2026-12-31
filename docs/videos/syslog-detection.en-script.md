# Finding attacks in syslog — narration script

Generated from `deep-dive-build/scenes_syslog_en.py` by `youtube/make_text.py`.

## 0:00 Introduction

> Network devices and servers write down what happens in short records called syslog.
>
> In this video, we look at how to find signs of an attack in those records, step by step.
>
> All the logs you see were made for this explanation.

## 0:15 Repeated failures

> We start with an easy one. The same address fails to log in twelve times in a row.
>
> A single line could just be a typing mistake. A long series suggests password guessing.
>
> This tool raises an alert at five failures within an hour.

## 0:32 Count it differently

> But what if sixty different addresses each fail only once?
>
> Counted by attacker, each one has a single failure, so there is no alert.
>
> Counted by target, sixty different sources are failing on the same server.
>
> The logs are the same. Counting them differently changes what you see.
>
> The reverse also happens. One address tries sixty machines, once each. For that, count how many machines each source has tried.

## 1:00 Success after failure

> Next, look for a success after the failures.
>
> This address failed six times, and then it logged in. The password may have been guessed, so check it right away.
>
> An employee who makes two typing mistakes and then logs in does not trigger an alert.

## 1:17 Firewall logs

> In firewall logs, the order of events is the clue.
>
> The firewall detects an attack from outside, but it does not block it.
>
> Two minutes later, the targeted server opens a connection back to the attacker.
>
> On its own, that record is ordinary, permitted traffic. Only together with the earlier line does it look dangerous.
>
> We checked this with logs in both the FortiGate and Palo Alto formats.

## 1:45 New log patterns

> Some logs can't be found by keyword at all.
>
> So the tool groups similar logs into patterns, and reports only a pattern that is new for that device.
>
> In this example, the same scheduled job is logged again and again. Then an unfamiliar line appears.
>
> It is a new user with the same rights as the administrator. The log itself was marked as plain information.

## 2:11 What syslog can't show

> There are limits to what syslog can tell you.
>
> It does not show the contents of the traffic, or anything the device did not record.
>
> An intruder may also delete the records. It is safer to send logs to another server right away.

## 2:26 Summary

> The point is not to read every line. It is to count them, put them in order, and connect them.
>
> None of these checks use AI. You can ask AI for an explanation when you want one.
>
> There will be false alarms, and there will be misses. Always confirm with the original logs.
>
> Thank you for watching.
