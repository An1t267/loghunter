# LogHunter

A simple python program that scans security logs for any attack signatures.
It was designed to automate what I did manually in my home security lab project,
where I scanned the logs manually line by line.

## Detection features

- SSH brute force - lots of login attempts to the server from single IP address and then
a CRITICAL alert when that same IP succeeded in logging in (which means that the attacker succeeded to get access to the system)
- Account creation - when the user is added into the system.
- Privilege escalation - the user has been added into an administrative group (sudo, admin, wheel, root), CRITICAL alert as it grants admin rights.
- SQL Injection detection - looks for any SQL injections in the web requests (with boolean OR/AND conditions, UNION SELECT, and SQL comments) and classify the type of injection.

## How to run the program

```
python loghunter.py
```

By default, LogHunter scans two files: sample_auth.log, which is a small log file that simulates
a SSH brute force attack and backdoor account creation and sample_web.log, which simulates SQL injection in web requests.

## Example Output

![LogHunter output](loghunter-output.png)

## Program Description

LogHunter scans the log file line by line and detects the attack signatures
by counting the number of failed login attempts per IP address, detects IPs that later succeed to enter,
detects account creations and group-changes. It also scans web requests logs for SQL injection using regexes.
At the end it prints the summary of the findings.

## Motivation behind the project

I've had hands-on experiences SQL injections and that work really made me want to build a tool that could spot them automatically in logs, instead of having a defender just sit there and catch those injections by eyes. Loghunter started with login attacks and I'm trying to expand it toward detecting injection attempts too. The purpose of this isn't to replace the defender but to help their work become faster, plus AI is not always 100% correct so it will requires the defender to work with it, so more like a "buddy" to the defender. Although this is still a very basic work, I'm still trying everyday to develop it with the new skills I'm learning. (JavaScript, SQL, blue team level 1 cert)

## Future Work

- Scan real auth.log of Linux systems and windows Sysmon logs, not only sample files
- Ability for users to define their detection rules in a config file
- HTML report generation
