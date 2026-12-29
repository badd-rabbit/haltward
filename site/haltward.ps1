# Downloads Haltward for Windows, checks its signature, and runs it.
#
#   powershell -ExecutionPolicy Bypass -File haltward.ps1 --try        see what it would do, without changing anything
#   powershell -ExecutionPolicy Bypass -File haltward.ps1 --install    install it
#
# Anything else is passed on too, such as --help.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$link = 'https://github.com/badd-rabbit/haltward/releases/latest/download'
$archive = 'haltward-windows-x64.tar.gz'
$certificate = 'MIID4zCCAkugAwIBAgIJAKxqh2Ow8BXcMA0GCSqGSIb3DQEBCwUAMBMxETAPBgNVBAMMCEhhbHR3YXJkMCAXDTI2MTIyOTE2MzEyOVoYDzIwNTExMjIzMTYzMTI5WjATMREwDwYDVQQDDAhIYWx0d2FyZDCCAaIwDQYJKoZIhvcNAQEBBQADggGPADCCAYoCggGBALxvD2Wo9K+qt+L6FUH2fNth5AKynjs9Qo8i9n6dtf6RVJs/XAvP0w7/aQTBV+RuBsnPaJzNKccLY8jSZnY7Slt/Dyy5UOws2aa4+3yNRcfRfoMNqaqbowoQQfzulBCs1vNLKoskYoPARNNqqDjwXc89Sdx3n5ZhiEnVH/hKoTCRqSp6s4s2TAeDTfamiY5IXCnHORnUNW0ED7EiJ9Tstqh3VyoAufKFxZ3/Pb2knZDyGoZ/WUVtrGQYKiXStVzRup7slKo5fgVta0uRw6+XzPcvjMx3PeWNHv6k9ADmhdIux+YLRgOQA+kyi6iKuGbnRbtXbZAJHh8SroWehqQ61weEhNOdBPX81y8aM+6uI5VUJbCoDQTCqBt0W/a2SaTnkhnz2XRHkQcsgb7O0DrgMhnn17iGipEHAW3iXrlWfY0/ExJoAONKosKbnwhW6y0FqFiHYNf7o4JMHMAddNyu7+35EtQaCcXMwv56WRpPWugw8HzH4cec96YkgfE+zKamDwIDAQABozgwNjAMBgNVHRMBAf8EAjAAMA4GA1UdDwEB/wQEAwIHgDAWBgNVHSUBAf8EDDAKBggrBgEFBQcDAzANBgkqhkiG9w0BAQsFAAOCAYEAeaUR4QFEQRx2/yED9ihg+hYn9PbaJwyO5QrbPM5GNM7DLnzukkgj6vfh8gejPlVI6XVUi8QTL2Ualfa3e7YikTzk/q1+TPo1htYpY4sWM29AgT1GZvKWmeCIeY2rzGiSkTI2/UyVGj+ela3JmXF5EfgfK3IDMDwmHTIJMPKhuHQgEsgTldNVM4zeH7/i6fVC8civfHEjBLHnH2KVPusHRdlXeBc42RUxB06mz/o8Fi132wuzS/pUryqZ1QkbDuFRhAauOewXVBOLIMOVDEPXvH3JaGiSody4oQwhn4EiFkGIi7FDRYignpuarfPcu49l3Dta8e8rp0X7yTvrq00Zhg80aPMsv5DivkkCqGC1KJicFWTI/txsM4NWBQ0KvseOSEOmlGAWEgFqCH6WWIPnSkVwJ24VqYy3uXvs6dkOHyqBbagOwQe3+qqRkvlTe+ASD9ks9eisnNEC0H5wHxekriuHhTqLsKeVHRuJ54uFepwD3iLWoCSdNP7JH9jnD89V'

if ($args.Count -eq 0) {
    Write-Host 'Say what to do: --try to look around first, or --install.'
    exit 2
}
$folder = Join-Path ([IO.Path]::GetTempPath()) ('haltward-' + [Guid]::NewGuid())
$code = 1
try {
    New-Item -ItemType Directory $folder | Out-Null
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    Write-Host 'Downloading Haltward.'
    foreach ($file in 'checksums.txt', 'checksums.txt.sig', $archive) {
        try { Invoke-WebRequest -UseBasicParsing "$link/$file" -OutFile (Join-Path $folder $file) }
        catch { throw 'The download did not work. Check your internet connection and try again.' }
    }

    $list = [IO.File]::ReadAllBytes((Join-Path $folder 'checksums.txt'))
    $signature = [IO.File]::ReadAllBytes((Join-Path $folder 'checksums.txt.sig'))
    $public = New-Object Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList @(, [Convert]::FromBase64String($certificate))
    $key = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($public)
    $sha256 = [Security.Cryptography.HashAlgorithmName]::SHA256
    if (-not $key.VerifyData($list, $signature, $sha256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)) {
        throw 'The signature is wrong, so nothing was run. Please tell us: https://github.com/badd-rabbit/haltward/issues'
    }
    $line = [Text.Encoding]::ASCII.GetString($list) -split "`n" | Where-Object { $_.Trim().EndsWith("  $archive") }
    $found = (Get-FileHash -Algorithm SHA256 (Join-Path $folder $archive)).Hash
    if (-not $line -or ($line -split ' ')[0] -ne $found) {
        throw 'The download is damaged or was changed, so nothing was run. Please tell us: https://github.com/badd-rabbit/haltward/issues'
    }

    & "$env:SystemRoot\System32\tar.exe" -xzf (Join-Path $folder $archive) -C $folder
    if ($LASTEXITCODE -ne 0) { throw 'Haltward could not be unpacked. Is the disk full?' }
    & (Join-Path $folder 'haltward.exe') @args
    $code = $LASTEXITCODE
}
catch { Write-Host $_.Exception.Message }
finally { Remove-Item -Recurse -Force $folder -ErrorAction SilentlyContinue }
exit $code
