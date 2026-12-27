// Haltward's built-in file rules. Apache-2.0.
// meta.confidence: "high" may lead to action. Anything else only notifies.

rule eicar_test_file
{
    meta:
        confidence = "high"
        summary = "This is the harmless EICAR file used to test antivirus apps."
        source = "https://www.eicar.org/download-anti-malware-testfile/"
    strings:
        // Written in hex so this file does not set off other antivirus apps.
        $body = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 }
    condition:
        $body at 0 and filesize <= 128
}
