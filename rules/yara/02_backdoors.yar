/*
    ForensicSentinel — YARA Rules: Backdoors & Shell Access
    File: rules/yara/02_backdoors.yar
*/

rule Shell_Backdoor
{
    meta:
        description = "Detects shell backdoor indicators"
        severity    = "CRITICAL"
        author      = "ForensicSentinel"

    strings:
        $b1 = "/bin/sh"   ascii
        $b2 = "/bin/bash" ascii
        $b3 = "/bin/ash"  ascii
        $b4 = "nc -l"     ascii
        $b5 = "netcat"    ascii nocase
        $b6 = "telnetd"   ascii nocase
        $b7 = "bind_shell" ascii nocase

    condition:
        any of them
}

rule Reverse_Shell_Indicators
{
    meta:
        description = "Detects reverse shell patterns"
        severity    = "CRITICAL"
        author      = "ForensicSentinel"

    strings:
        $r1 = "bash -i"          ascii
        $r2 = "exec /bin/sh"     ascii
        $r3 = "/dev/tcp/"        ascii
        $r4 = "ncat"             ascii nocase
        $r5 = "socat"            ascii nocase

    condition:
        any of them
}

rule Privilege_Escalation
{
    meta:
        description = "Detects privilege escalation indicators"
        severity    = "HIGH"
        author      = "ForensicSentinel"

    strings:
        $e1 = "setuid(0)"   ascii
        $e2 = "setgid(0)"   ascii
        $e3 = "chmod 777"   ascii
        $e4 = "chmod 4755"  ascii
        $e5 = ":0:0:"       ascii   // root UID/GID in passwd

    condition:
        any of them
}
