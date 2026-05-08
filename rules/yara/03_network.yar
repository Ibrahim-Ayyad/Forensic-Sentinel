/*
    ForensicSentinel — YARA Rules: Suspicious Network Activity
    File: rules/yara/03_network.yar
*/

rule Suspicious_URLs
{
    meta:
        description = "Detects suspicious or C2-like URLs and IPs"
        severity    = "HIGH"
        author      = "ForensicSentinel"

    strings:
        $u1 = /https?:\/\/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/ ascii
        $u2 = ".onion"       ascii
        $u3 = "pastebin.com" ascii nocase
        $u4 = "ngrok.io"     ascii nocase
        $u5 = "dyndns"       ascii nocase

    condition:
        any of them
}

rule C2_Beacon_Patterns
{
    meta:
        description = "Detects potential C2 beaconing strings"
        severity    = "CRITICAL"
        author      = "ForensicSentinel"

    strings:
        $c1 = "User-Agent: Mozilla" ascii nocase
        $c2 = "beacon"    ascii nocase
        $c3 = "checkin"   ascii nocase
        $c4 = "heartbeat" ascii nocase
        $c5 = "wget -q -O" ascii
        $c6 = "curl -s"   ascii

    condition:
        2 of them
}

rule Download_Tools
{
    meta:
        description = "Detects download utility usage (potential dropper)"
        severity    = "HIGH"
        author      = "ForensicSentinel"

    strings:
        $d1 = "wget"  ascii nocase
        $d2 = "curl"  ascii nocase
        $d3 = "tftp"  ascii nocase
        $d4 = "ftpget" ascii nocase

    condition:
        any of them
}
