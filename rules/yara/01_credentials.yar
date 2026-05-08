/*
    ForensicSentinel — YARA Rules: Hardcoded Credentials
    File: rules/yara/01_credentials.yar
    Add new credential patterns below. One rule per threat type.
*/

rule Hardcoded_Credentials
{
    meta:
        description = "Detects hardcoded credentials in firmware"
        severity    = "HIGH"
        author      = "ForensicSentinel"

    strings:
        $s1 = "admin"      ascii wide nocase
        $s2 = "root"       ascii wide nocase
        $s3 = "password"   ascii wide nocase
        $s4 = "12345"      ascii wide
        $s5 = "default"    ascii wide nocase
        $s6 = "iotgoatuser" ascii wide nocase
        $s7 = "7ujMko0vizxv" ascii wide

    condition:
        2 of them
}

rule Weak_Default_Passwords
{
    meta:
        description = "Common default IoT passwords"
        severity    = "HIGH"
        author      = "ForensicSentinel"

    strings:
        $p1 = "admin123"   ascii nocase
        $p2 = "1234567890" ascii
        $p3 = "password123" ascii nocase
        $p4 = "letmein"    ascii nocase
        $p5 = "qwerty"     ascii nocase
        $p6 = "abc123"     ascii nocase

    condition:
        any of them
}
