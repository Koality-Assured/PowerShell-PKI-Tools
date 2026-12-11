<#
.SYNOPSIS
    Enterprise PKCS#10 Certificate Signing Request (CSR) cryptographic validator.

.DESCRIPTION
    Performs comprehensive cryptographic, syntactic, and policy verification of PKCS#10 certificate
    signing requests (.req / .csr):
    - Validates cryptographic proof-of-possession signature to detect tampering or private key mismatch.
    - Decodes Subject Distinguished Name (DN) into structured key-value attributes (CN, O, OU, L, ST, C).
    - Extracts Subject Alternative Names (SANs) including DNS names, IP addresses, UPNs, and URIs.
    - Enforces cryptographic key size policies (RSA minimum 2048/4096-bit, ECC minimum P-256/P-384).
    - Enforces signature hash algorithm policies, rejecting deprecated algorithms (MD5, SHA-1).
    - Computes SHA-256 fingerprint for audit logging and change-control verification.
    - Returns structured PSCustomObject with pass/fail evaluation and granular policy violation details.

.PARAMETER Path
    Path to one or more PKCS#10 CSR files (.csr, .req, .pem). Supports pipeline input.

.PARAMETER Content
    Raw string content of a CSR in PEM or Base64 format.

.PARAMETER MinRsaKeySize
    Minimum acceptable RSA key size in bits. Default: 2048.

.PARAMETER MinEccKeySize
    Minimum acceptable ECC key size in bits. Default: 256.

.PARAMETER AllowedSignatureAlgorithms
    List of acceptable digital signature algorithms (friendly names or OIDs). When non-empty, CSRs using unlisted signature algorithms fail validation. Default: SHA256, SHA384, SHA512 variants.

.PARAMETER ForbiddenSignatureAlgorithms
    List of explicitly banned weak signature algorithms. Default: MD2, MD5, SHA1 variants.

.PARAMETER RequireSan
    Enforces that the request MUST contain at least one Subject Alternative Name (SAN).

.PARAMETER DisallowWildcardSan
    Enforces that Subject Alternative Names MUST NOT contain wildcard domains (e.g. *.example.com).

.PARAMETER DisallowUpnSan
    Enforces that Subject Alternative Names MUST NOT contain a User Principal Name (UPN otherName, OID 1.3.6.1.4.1.311.20.2.3) to prevent ADCS ESC1 identity spoofing.

.PARAMETER Strict
    Enables strict CSR policy enforcement (-RequireSan, -DisallowWildcardSan, and -DisallowUpnSan).

.PARAMETER AsJson
    Serializes and outputs the resulting validation object as a JSON string.

.EXAMPLE
    Test-CsrRequest -Path 'C:\Admin\HICA01.req'

.EXAMPLE
    Get-ChildItem -Path '.\Requests' -Filter *.req | Test-CsrRequest -MinRsaKeySize 4096 -RequireSan
#>

[CmdletBinding(DefaultParameterSetName = 'ByPath')]
param(
    [Parameter(Position = 0, Mandatory = $true, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true, ParameterSetName = 'ByPath')]
    [ValidateNotNullOrEmpty()]
    [string[]]$Path,

    [Parameter(Position = 0, Mandatory = $true, ParameterSetName = 'ByContent')]
    [ValidateNotNullOrEmpty()]
    [string]$Content,

    [Parameter()]
    [ValidateRange(2048, 8192)]
    [int]$MinRsaKeySize = 2048,

    [Parameter()]
    [ValidateRange(256, 521)]
    [int]$MinEccKeySize = 256,

    [Parameter()]
    [string[]]$AllowedSignatureAlgorithms = @(
        'sha256RSA', 'sha384RSA', 'sha512RSA',
        'sha256ECDSA', 'sha384ECDSA', 'sha512ECDSA',
        '1.2.840.113549.1.1.11', '1.2.840.113549.1.1.12', '1.2.840.113549.1.1.13',
        '1.2.840.10045.4.3.2', '1.2.840.10045.4.3.3', '1.2.840.10045.4.3.4'
    ),

    [Parameter()]
    [string[]]$ForbiddenSignatureAlgorithms = @(
        'md2RSA', 'md5RSA', 'sha1RSA', 'sha1ECDSA', 'sha1NoSign', 'md5', 'sha1',
        '1.2.840.113549.1.1.4', '1.2.840.113549.1.1.5'
    ),

    [Parameter()]
    [switch]$RequireSan,

    [Parameter()]
    [switch]$DisallowWildcardSan,

    [Parameter()]
    [switch]$DisallowUpnSan,

    [Parameter()]
    [switch]$Strict,

    [Parameter()]
    [switch]$AsJson,

    [Parameter(DontShow = $true)]
    [ValidateSet('Auto', 'DotNet', 'Com', 'CertUtil')]
    [string]$Decoder = 'Auto'
)

begin {
    $sigAlgOidMap = @{
        'sha256RSA'   = '1.2.840.113549.1.1.11'
        'sha384RSA'   = '1.2.840.113549.1.1.12'
        'sha512RSA'   = '1.2.840.113549.1.1.13'
        'sha256ECDSA' = '1.2.840.10045.4.3.2'
        'sha384ECDSA' = '1.2.840.10045.4.3.3'
        'sha512ECDSA' = '1.2.840.10045.4.3.4'
        'md2RSA'      = '1.2.840.113549.1.1.2'
        'md5RSA'      = '1.2.840.113549.1.1.4'
        'sha1RSA'     = '1.2.840.113549.1.1.5'
        'sha1ECDSA'   = '1.2.840.10045.4.1'
    }

    $oidToSigAlgMap = @{}
    foreach ($kvp in $sigAlgOidMap.GetEnumerator()) {
        $oidToSigAlgMap[$kvp.Value] = $kvp.Key
    }

    function ConvertFrom-CertUtilCsrOutput {
        param(
            [Parameter(Mandatory = $true)]
            [AllowEmptyCollection()]
            [object[]]$CertUtilOutput
        )

        $certutilText = ($CertUtilOutput | ForEach-Object { if ($null -ne $_) { $_.ToString() } }) -join "`n"
        $res = [PSCustomObject]@{
            Decoded               = $false
            SignatureValid        = $false
            Subject               = ''
            KeySizeBits           = 0
            KeyAlgorithm          = 'Unknown'
            SignatureAlgorithm    = 'Unknown'
            SignatureAlgorithmOid = $null
            SanList               = (New-Object System.Collections.Generic.List[string])
            UpnSans               = (New-Object System.Collections.Generic.List[string])
            ExtensionList         = (New-Object System.Collections.Generic.List[string])
            Violations            = (New-Object System.Collections.Generic.List[string])
        }

        if ($certutilText -notmatch '(?m)^PKCS10 Certificate Request:') {
            return $res
        }

        $res.Decoded = $true
        $hasValidSigLine = $certutilText -match '(?m)^\s*Signature matches Public Key\s*$'
        $hasSigError = $certutilText -match '(?mi)Signature does not match Public key|Signature matches Public Key:\s*FALSE|STATUS_INVALID_SIGNATURE|command FAILED'
        $res.SignatureValid = ($hasValidSigLine -and -not $hasSigError)

        # Subject DN (multi-line indented RDNs under Subject:)
        if ($certutilText -match '(?ms)^Subject:[ \t]*\r?\n((?:[ \t]{4,}[^\r\n]+\r?\n?)+)') {
            $rdnLines = $matches[1] -split '\r?\n' |
                ForEach-Object { $_.Trim() } |
                Where-Object { $_ -and $_ -notmatch '^Name Hash\(' }
            if ($rdnLines) {
                $res.Subject = ($rdnLines -join ', ')
            }
        }

        # Public Key Length
        if ($certutilText -match '(?m)^Public Key Length:\s*([0-9]+)\s*bits') {
            $res.KeySizeBits = [int]$matches[1]
        }

        # Public Key Algorithm (Algorithm ObjectId on indented line under Public Key Algorithm:)
        if ($certutilText -match '(?ms)^Public Key Algorithm:[ \t]*\r?\n[ \t]*Algorithm ObjectId:\s*([0-9.]+)(?:[ \t]+([^\r\n]+))?') {
            $pubKeyOid = $matches[1].Trim()
            $pubKeyName = if ($matches[2]) { $matches[2].Trim() } else { '' }
            $res.KeyAlgorithm = if (-not [string]::IsNullOrWhiteSpace($pubKeyName)) { $pubKeyName } else { $pubKeyOid }
        }

        # Signature Algorithm (Algorithm ObjectId on indented line under Signature Algorithm:)
        if ($certutilText -match '(?ms)^Signature Algorithm:[ \t]*\r?\n[ \t]*Algorithm ObjectId:\s*([0-9.]+)(?:[ \t]+([^\s\r\n]+))?') {
            $res.SignatureAlgorithmOid = $matches[1].Trim()
            if ($matches[2] -and -not [string]::IsNullOrWhiteSpace($matches[2])) {
                $res.SignatureAlgorithm = $matches[2].Trim()
            } else {
                $res.SignatureAlgorithm = $res.SignatureAlgorithmOid
            }
        }

        # Extensions list & duplicate OID detection
        $extMatches = [regex]::Matches($certutilText, '(?m)^[ \t]{4}([0-9]+(?:\.[0-9]+)+):[ \t]*Flags\s*=[^\r\n]*\r?\n[ \t]{4}([^\r\n]+)')
        $seenExtOids = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($em in $extMatches) {
            $extOid = $em.Groups[1].Value.Trim()
            $extName = $em.Groups[2].Value.Trim()
            $res.ExtensionList.Add("$extName ($extOid)")
            if ($seenExtOids.Contains($extOid)) {
                $res.Violations.Add("Duplicate X.509 extension detected for OID '$extOid' ($extName): RFC 5280 Section 4.2 prohibits duplicate extensions (extension smuggling risk).")
            } else {
                [void]$seenExtOids.Add($extOid)
            }
        }

        # Extract SANs from certutilText (multiline-anchored, matching COM path validation)
        $dnsMatches = [regex]::Matches($certutilText, '(?m)^\s*DNS Name=([^\r\n]*)')
        foreach ($m in $dnsMatches) {
            $rawDns = $m.Groups[1].Value.Trim(' ')
            if ([string]::IsNullOrWhiteSpace($rawDns) -or $rawDns -match "[\x00-\x1F\x7F]") {
                $res.Violations.Add("Malformed DNS Subject Alternative Name: contains invalid characters, control bytes, or is empty.")
            } else {
                $res.SanList.Add("DNS: $($rawDns.Trim())")
            }
        }

        $rfcMatches = [regex]::Matches($certutilText, '(?m)^\s*RFC822 Name=([^\r\n]*)')
        foreach ($m in $rfcMatches) {
            $rfcVal = $m.Groups[1].Value.Trim()
            if (-not [string]::IsNullOrWhiteSpace($rfcVal)) {
                $res.SanList.Add("RFC822: $rfcVal")
            }
        }

        $uriMatches = [regex]::Matches($certutilText, '(?m)^\s*URL=([^\r\n]*)')
        foreach ($m in $uriMatches) {
            $uriVal = $m.Groups[1].Value.Trim()
            if (-not [string]::IsNullOrWhiteSpace($uriVal)) {
                $res.SanList.Add("URI: $uriVal")
            }
        }

        $ipMatches = [regex]::Matches($certutilText, '(?m)^\s*IP Address=([^\r\n]*)')
        foreach ($m in $ipMatches) {
            $ipVal = $m.Groups[1].Value.Trim()
            $parsedIp = $null
            if ([System.Net.IPAddress]::TryParse($ipVal, [ref]$parsedIp)) {
                $res.SanList.Add("IP: $($parsedIp.ToString())")
            } else {
                $res.Violations.Add("Malformed IP Subject Alternative Name: '$ipVal' is not a valid IP address.")
            }
        }

        $upnMatches = [regex]::Matches($certutilText, '(?m)^\s*Principal Name=([^\r\n]*)')
        foreach ($m in $upnMatches) {
            $rawUpn = $m.Groups[1].Value.Trim(' ')
            if ([string]::IsNullOrWhiteSpace($rawUpn) -or $rawUpn -match "[\x00-\x1F\x7F]") {
                $res.Violations.Add("Malformed UPN Subject Alternative Name (OID 1.3.6.1.4.1.311.20.2.3): contains invalid characters, control bytes, or is empty.")
                $res.UpnSans.Add("<malformed>")
            } else {
                $upnVal = $rawUpn.Trim()
                $res.SanList.Add("UPN: $upnVal")
                $res.UpnSans.Add($upnVal)
            }
        }

        return $res
    }

    function Parse-DistinguishedName {
        param([string]$DnString)
        $result = [ordered]@{}
        if ([string]::IsNullOrWhiteSpace($DnString)) { return $result }

        # Split DN while respecting escaped or quoted commas
        $pattern = ',(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)'
        $components = [regex]::Split($DnString, $pattern)
        foreach ($comp in $components) {
            $trimmed = $comp.Trim()
            $idx = $trimmed.IndexOf('=')
            if ($idx -gt 0) {
                $key = $trimmed.Substring(0, $idx).Trim()
                $val = $trimmed.Substring($idx + 1).Trim().Trim('"')
                $result[$key] = $val
            }
        }
        return $result
    }

    function Compute-Sha256String {
        param([string]$Text)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text.Trim())
        $hashBytes = $sha.ComputeHash($bytes)
        $sha.Dispose()
        return ($hashBytes | ForEach-Object { $_.ToString("X2") }) -join ''
    }

    function Test-CsrStringContent {
        param(
            [string]$RawText,
            [string]$SourcePath = 'RawContent'
        )

        $violations = New-Object System.Collections.Generic.List[string]
        $warnings   = New-Object System.Collections.Generic.List[string]

        # Normalize line endings and extract base64 text
        $cleaned = $RawText.Trim()
        $sha256Fingerprint = Compute-Sha256String -Text $cleaned

        $subjectDn = ''
        $keyAlgorithm = 'Unknown'
        $keySize = 0
        $sigAlgorithm = 'Unknown'
        $sigAlgorithmOid = $null
        $sigValid = $false
        $sanList = New-Object System.Collections.Generic.List[string]
        $upnSans = New-Object System.Collections.Generic.List[string]
        $extensionList = New-Object System.Collections.Generic.List[string]
        $decodedSuccessfully = $false

        # Attempt 1: Modern .NET (System.Security.Cryptography.X509Certificates.CertificateRequest) if available
        $certReqType = [Type]::GetType("System.Security.Cryptography.X509Certificates.CertificateRequest, System.Security.Cryptography.X509Certificates")
        if ($Decoder -in @('Auto', 'DotNet') -and $certReqType) {
            try {
                # Strip PEM headers if present to get raw bytes
                $pemBody = $cleaned -replace '-----BEGIN [^-]+-----', '' -replace '-----END [^-]+-----', '' -replace '\s+', ''
                $derBytes = [Convert]::FromBase64String($pemBody)

                # Extract true PKCS#10 signatureAlgorithm OID from outer CertificationRequest ASN.1
                # ($reqObj.HashAlgorithm reflects the caller-supplied signerHashAlgorithm, not the CSR's embedded OID)
                $asnReaderType = [Type]::GetType("System.Formats.Asn1.AsnReader, System.Formats.Asn1")
                if ($asnReaderType) {
                    $ruleSet = [System.Formats.Asn1.AsnEncodingRules]::DER
                    $csrReader = [System.Formats.Asn1.AsnReader]::new($derBytes, $ruleSet)
                    $csrSeq = $csrReader.ReadSequence()
                    [void]$csrSeq.ReadSequence() # certificationRequestInfo
                    $sigAlgSeq = $csrSeq.ReadSequence() # signatureAlgorithm AlgorithmIdentifier
                    $sigAlgorithmOid = $sigAlgSeq.ReadObjectIdentifier()
                    if (-not [string]::IsNullOrWhiteSpace($sigAlgorithmOid)) {
                        if ($oidToSigAlgMap.ContainsKey($sigAlgorithmOid)) {
                            $sigAlgorithm = $oidToSigAlgMap[$sigAlgorithmOid]
                        } else {
                            $sigAlgorithm = $sigAlgorithmOid
                        }
                    }
                }

                $loadOptsType = [Type]::GetType("System.Security.Cryptography.X509Certificates.CertificateRequestLoadOptions, System.Security.Cryptography.X509Certificates")
                $loadMethod = $null
                if ($loadOptsType) {
                    $loadMethod = $certReqType.GetMethod(
                        "LoadSigningRequest",
                        [Type[]]@(
                            [byte[]],
                            [System.Security.Cryptography.HashAlgorithmName],
                            $loadOptsType,
                            [System.Security.Cryptography.RSASignaturePadding]
                        )
                    )
                }

                if ($loadMethod) {
                    $unsafeExtOpt = [System.Enum]::Parse($loadOptsType, 'UnsafeLoadCertificateExtensions')
                    $skipSigOpt = [System.Enum]::Parse($loadOptsType, 'SkipSignatureValidation')
                    $skipSigAndExtOpt = [System.Enum]::ToObject($loadOptsType, ([int]$unsafeExtOpt -bor [int]$skipSigOpt))

                    $reqObj = $null
                    try {
                        # UnsafeLoadCertificateExtensions is required so PKCS#9 1.2.840.113549.1.9.14 populates CertificateExtensions
                        $reqObj = $loadMethod.Invoke($null, @($derBytes, [System.Security.Cryptography.HashAlgorithmName]::SHA256, $unsafeExtOpt, $null))
                        $sigValid = $true
                    } catch {
                        $innerEx = $_.Exception
                        while (($innerEx -is [System.Reflection.TargetInvocationException] -or $innerEx -is [System.Management.Automation.MethodInvocationException]) -and $innerEx.InnerException) {
                            $innerEx = $innerEx.InnerException
                        }
                        if ($innerEx -is [System.Security.Cryptography.CryptographicException]) {
                            $reqObj = $loadMethod.Invoke($null, @($derBytes, [System.Security.Cryptography.HashAlgorithmName]::SHA256, $skipSigAndExtOpt, $null))
                            $sigValid = $false
                            $violations.Add("Cryptographic signature check failed: The CSR signature is invalid, corrupted, or does not match public key.")
                        } else {
                            throw
                        }
                    }

                    if ($reqObj) {
                        if ($reqObj.SubjectName) {
                            $subjectDn = $reqObj.SubjectName.Name
                        }

                        if ($reqObj.PublicKey) {
                            if ($reqObj.PublicKey.Oid) {
                                $keyAlgorithm = $reqObj.PublicKey.Oid.FriendlyName
                                if ([string]::IsNullOrWhiteSpace($keyAlgorithm)) {
                                    $keyAlgorithm = $reqObj.PublicKey.Oid.Value
                                }
                            }
                            $rsaKey = $null; $ecdsaKey = $null; $dsaKey = $null
                            try {
                                $rsaKey = $reqObj.PublicKey.GetRSAPublicKey()
                                if ($rsaKey) { $keySize = $rsaKey.KeySize }
                            } catch { } finally { if ($rsaKey) { $rsaKey.Dispose() } }
                            if ($keySize -eq 0) {
                                try {
                                    $ecdsaKey = $reqObj.PublicKey.GetECDsaPublicKey()
                                    if ($ecdsaKey) { $keySize = $ecdsaKey.KeySize }
                                } catch { } finally { if ($ecdsaKey) { $ecdsaKey.Dispose() } }
                            }
                            if ($keySize -eq 0) {
                                try {
                                    $dsaKey = $reqObj.PublicKey.GetDSAPublicKey()
                                    if ($dsaKey) { $keySize = $dsaKey.KeySize }
                                } catch { } finally { if ($dsaKey) { $dsaKey.Dispose() } }
                            }
                            if ($keySize -eq 0 -and $reqObj.PublicKey.Key) {
                                $keySize = $reqObj.PublicKey.Key.KeySize
                            }
                        }

                        $extensionsDecoded = $true
                        if ($reqObj.CertificateExtensions) {
                            $seenExtensionOids = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                            foreach ($ext in $reqObj.CertificateExtensions) {
                                $extOid = $ext.Oid.Value
                                $extName = $ext.Oid.FriendlyName
                                $extensionList.Add("$extName ($extOid)")

                                if ($seenExtensionOids.Contains($extOid)) {
                                    $violations.Add("Duplicate X.509 extension detected for OID '$extOid' ($extName): RFC 5280 Section 4.2 prohibits duplicate extensions (extension smuggling risk).")
                                } else {
                                    [void]$seenExtensionOids.Add($extOid)
                                }

                                if ($extOid -eq '2.5.29.17') {
                                    if ($asnReaderType -and $ext.RawData) {
                                        try {
                                            $ruleSet = [System.Formats.Asn1.AsnEncodingRules]::DER
                                            $reader = [System.Formats.Asn1.AsnReader]::new($ext.RawData, $ruleSet)
                                            $seq = $reader.ReadSequence()
                                            while ($seq.HasData) {
                                                $tag = $seq.PeekTag()
                                                if ($tag.TagClass -eq [System.Formats.Asn1.TagClass]::ContextSpecific) {
                                                    switch ($tag.TagValue) {
                                                        0 {
                                                            $otherTag = [System.Formats.Asn1.Asn1Tag]::new([System.Formats.Asn1.TagClass]::ContextSpecific, 0, $true)
                                                            $otherSeq = $seq.ReadSequence($otherTag)
                                                            $otherOid = $otherSeq.ReadObjectIdentifier()
                                                            $valTag = [System.Formats.Asn1.Asn1Tag]::new([System.Formats.Asn1.TagClass]::ContextSpecific, 0, $true)
                                                            $valSeq = $otherSeq.ReadSequence($valTag)
                                                            if ($otherOid -eq '1.3.6.1.4.1.311.20.2.3') {
                                                                $strTag = $valSeq.PeekTag()
                                                                $upnVal = $valSeq.ReadCharacterString([System.Formats.Asn1.UniversalTagNumber]$strTag.TagValue)
                                                                if ([string]::IsNullOrWhiteSpace($upnVal) -or $upnVal -match "[\x00-\x1F\x7F]") {
                                                                    $violations.Add("Malformed UPN Subject Alternative Name (OID 1.3.6.1.4.1.311.20.2.3): contains invalid characters, control bytes, or is empty.")
                                                                    $upnSans.Add("<malformed>")
                                                                } else {
                                                                    $sanList.Add("UPN: $upnVal")
                                                                    $upnSans.Add($upnVal)
                                                                }
                                                            }
                                                            break
                                                        }
                                                        1 {
                                                            $rfcVal = $seq.ReadCharacterString([System.Formats.Asn1.UniversalTagNumber]::IA5String, $tag)
                                                            $sanList.Add("RFC822: $rfcVal")
                                                            break
                                                        }
                                                        2 {
                                                            $dnsVal = $seq.ReadCharacterString([System.Formats.Asn1.UniversalTagNumber]::IA5String, $tag)
                                                            if ([string]::IsNullOrWhiteSpace($dnsVal) -or $dnsVal -match "[\x00-\x1F\x7F]") {
                                                                $violations.Add("Malformed DNS Subject Alternative Name: contains invalid characters, control bytes, or is empty.")
                                                            } else {
                                                                $sanList.Add("DNS: $dnsVal")
                                                            }
                                                            break
                                                        }
                                                        6 {
                                                            $uriVal = $seq.ReadCharacterString([System.Formats.Asn1.UniversalTagNumber]::IA5String, $tag)
                                                            $sanList.Add("URI: $uriVal")
                                                            break
                                                        }
                                                        7 {
                                                            $ipBytes = $seq.ReadOctetString($tag)
                                                            if ($ipBytes.Length -notin @(4, 16)) {
                                                                $violations.Add("Malformed IP Subject Alternative Name: byte length $($ipBytes.Length) is invalid (must be 4 bytes for IPv4 or 16 bytes for IPv6).")
                                                            } else {
                                                                $ip = [System.Net.IPAddress]::new($ipBytes)
                                                                $sanList.Add("IP: $($ip.ToString())")
                                                            }
                                                            break
                                                        }
                                                        default {
                                                            [void]$seq.ReadEncodedValue()
                                                            break
                                                        }
                                                    }
                                                } else {
                                                    [void]$seq.ReadEncodedValue()
                                                }
                                            }
                                        } catch {
                                            Write-Verbose "Modern .NET ASN.1 SAN parsing incomplete: $_"
                                            $extensionsDecoded = $false
                                        }
                                    } else {
                                        $extensionsDecoded = $false
                                    }
                                }
                            }
                        }

                        $hasValidSigAlg = -not [string]::IsNullOrWhiteSpace($sigAlgorithm) -and $sigAlgorithm -ne 'Unknown'
                        $hasValidKeySize = $keySize -gt 0
                        if ($hasValidSigAlg -and $hasValidKeySize -and $extensionsDecoded) {
                            $decodedSuccessfully = $true
                        } else {
                            Write-Verbose "Modern .NET CertificateRequest decoding incomplete (sigAlg='$sigAlgorithm', keySize=$keySize, extDecoded=$extensionsDecoded); falling back."
                            $subjectDn = ''
                            $keyAlgorithm = 'Unknown'
                            $keySize = 0
                            $sigAlgorithm = 'Unknown'
                            $sigAlgorithmOid = $null
                            $sigValid = $false
                            $sanList.Clear()
                            $upnSans.Clear()
                            $extensionList.Clear()
                            $violations.Clear()
                            $warnings.Clear()
                        }
                    }
                } else {
                    $sigAlgorithm = 'Unknown'
                    $sigAlgorithmOid = $null
                }
            } catch {
                Write-Verbose "Modern .NET CertificateRequest decoder bypassed: $_"
                $decodedSuccessfully = $false
                $subjectDn = ''
                $keyAlgorithm = 'Unknown'
                $keySize = 0
                $sigAlgorithm = 'Unknown'
                $sigAlgorithmOid = $null
                $sigValid = $false
                $sanList.Clear()
                $upnSans.Clear()
                $extensionList.Clear()
                $violations.Clear()
                $warnings.Clear()
            }
        }

        # Attempt 2: Windows COM CX509CertificateRequestPkcs10 (Standard Windows enterprise decoder)
        if (-not $decodedSuccessfully -and $Decoder -in @('Auto', 'Com')) {
            try {
                $pkcs10 = New-Object -ComObject X509Enrollment.CX509CertificateRequestPkcs10 -ErrorAction Stop
                # InitializeDecode: 0x6 = XCN_CRYPT_STRING_ANY (Auto-detects PEM or Base64)
                $pkcs10.InitializeDecode($cleaned, 0x6)

                # Signature Verification: CheckSignature(0x1) verifies cryptographic proof-of-possession
                try {
                    $pkcs10.CheckSignature(0x1)
                    $sigValid = $true
                } catch {
                    $sigValid = $false
                    $violations.Add("Cryptographic signature check failed: The CSR signature is invalid, corrupted, or does not match public key.")
                }

                # Subject DN
                if ($pkcs10.Subject) {
                    $subjectDn = $pkcs10.Subject.Name
                }

                # Public Key properties
                if ($pkcs10.PublicKey) {
                    $keySize = $pkcs10.PublicKey.Length
                    if ($pkcs10.PublicKey.Algorithm) {
                        $keyAlgorithm = $pkcs10.PublicKey.Algorithm.FriendlyName
                        if ([string]::IsNullOrWhiteSpace($keyAlgorithm)) {
                            $keyAlgorithm = $pkcs10.PublicKey.Algorithm.Value
                        }
                    }
                }

                # Signature Algorithm (capture OID independently of FriendlyName)
                if ($pkcs10.SignatureAlgorithm) {
                    if (-not [string]::IsNullOrWhiteSpace($pkcs10.SignatureAlgorithm.Value)) {
                        $sigAlgorithmOid = $pkcs10.SignatureAlgorithm.Value
                    }
                    if (-not [string]::IsNullOrWhiteSpace($pkcs10.SignatureAlgorithm.FriendlyName)) {
                        $sigAlgorithm = $pkcs10.SignatureAlgorithm.FriendlyName
                    }
                }
                if ($sigAlgorithm -eq 'Unknown') {
                    if ($pkcs10.HashAlgorithm -and -not [string]::IsNullOrWhiteSpace($pkcs10.HashAlgorithm.FriendlyName)) {
                        $hashName = $pkcs10.HashAlgorithm.FriendlyName
                        if ($keyAlgorithm -match 'RSA') {
                            $sigAlgorithm = "${hashName}RSA"
                        } elseif ($keyAlgorithm -match 'ECC|ECDSA') {
                            $sigAlgorithm = "${hashName}ECDSA"
                        } else {
                            $sigAlgorithm = $hashName
                        }
                    } elseif ($sigAlgorithmOid) {
                        $sigAlgorithm = $sigAlgorithmOid
                    }
                }

                # Extensions (SAN, Key Usage, EKU)
                if ($pkcs10.X509Extensions) {
                    $seenExtensionOids = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                    foreach ($ext in $pkcs10.X509Extensions) {
                        $extOid = $ext.ObjectId.Value
                        $extName = $ext.ObjectId.FriendlyName
                        $extensionList.Add("$extName ($extOid)")

                        # Check for duplicate extensions (RFC 5280 Section 4.2 / Extension smuggling vulnerability)
                        if ($seenExtensionOids.Contains($extOid)) {
                            $violations.Add("Duplicate X.509 extension detected for OID '$extOid' ($extName): RFC 5280 Section 4.2 prohibits duplicate extensions (extension smuggling risk).")
                        } else {
                            [void]$seenExtensionOids.Add($extOid)
                        }

                        # OID 2.5.29.17: Subject Alternative Name
                        if ($extOid -eq '2.5.29.17') {
                            try {
                                $altNames = New-Object -ComObject X509Enrollment.CX509ExtensionAlternativeNames
                                $altNames.InitializeDecode(1, $ext.RawData(1))
                                foreach ($an in $altNames.AlternativeNames) {
                                    switch ($an.Type) {
                                        3 {
                                            $dnsVal = $an.strValue
                                            if ([string]::IsNullOrWhiteSpace($dnsVal) -or $dnsVal -match "[\x00-\x1F\x7F]") {
                                                $violations.Add("Malformed DNS Subject Alternative Name: contains invalid characters, control bytes, or is empty.")
                                            } else {
                                                $sanList.Add("DNS: $dnsVal")
                                            }
                                            break
                                        }
                                        2 {
                                            $sanList.Add("RFC822: $($an.strValue)")
                                            break
                                        }
                                        7 {
                                            $sanList.Add("URI: $($an.strValue)")
                                            break
                                        }
                                        8 {
                                            try {
                                                $rawBase64 = $an.RawData(1)
                                                $ipBytes = [Convert]::FromBase64String($rawBase64)
                                                if ($ipBytes.Length -notin @(4, 16)) {
                                                    $violations.Add("Malformed IP Subject Alternative Name: byte length $($ipBytes.Length) is invalid (must be 4 bytes for IPv4 or 16 bytes for IPv6).")
                                                } else {
                                                    $ip = [System.Net.IPAddress]::new($ipBytes)
                                                    $sanList.Add("IP: $($ip.ToString())")
                                                }
                                            } catch {
                                                $violations.Add("Malformed IP Subject Alternative Name: ASN.1 encoding error: $($_.Exception.Message)")
                                            }
                                            break
                                        }
                                        { $_ -eq 11 -or ($an.ObjectId -and $an.ObjectId.Value -eq '1.3.6.1.4.1.311.20.2.3') } {
                                            $upnVal = $an.strValue
                                            if ([string]::IsNullOrWhiteSpace($upnVal) -or $upnVal -match "[\x00-\x1F\x7F]") {
                                                $violations.Add("Malformed UPN Subject Alternative Name (OID 1.3.6.1.4.1.311.20.2.3): contains invalid characters, control bytes, or is empty.")
                                                $upnSans.Add("<malformed>")
                                            } else {
                                                $sanList.Add("UPN: $upnVal")
                                                $upnSans.Add($upnVal)
                                            }
                                            break
                                        }
                                        default {
                                            if (-not [string]::IsNullOrWhiteSpace($an.strValue)) {
                                                $sanList.Add("Other($($an.Type)): $($an.strValue)")
                                            }
                                            break
                                        }
                                    }
                                }
                            } catch {
                                $warnings.Add("Failed to parse structured Subject Alternative Name ASN.1 structure: $($_.Exception.Message)")
                                # Raw parsing fallback for SAN strings
                                if ($ext.RawData) {
                                    try {
                                        $rawStr = [System.Text.Encoding]::ASCII.GetString([Convert]::FromBase64String($ext.RawData(0x1)))
                                        $matches = [regex]::Matches($rawStr, '[a-zA-Z0-9_\-\.]+\.[a-zA-Z]{2,}')
                                        foreach ($m in $matches) {
                                            if (-not $sanList.Contains("DNS: $($m.Value)")) {
                                                $sanList.Add("DNS: $($m.Value)")
                                            }
                                        }
                                    } catch {
                                        $violations.Add("Malformed ASN.1 payload in Subject Alternative Name extension.")
                                    }
                                }
                            }
                        }
                    }
                }

                $decodedSuccessfully = $true
            } catch {
                Write-Verbose "COM PKCS10 decoder failed: $_"
            }
        }

        # Attempt 3: CertUtil fallback parsing for Windows environments without COM enrollment registered
        if (-not $decodedSuccessfully -and $Decoder -in @('Auto', 'CertUtil') -and (Get-Command -Name certutil -ErrorAction SilentlyContinue)) {
            $tempFile = [System.IO.Path]::GetTempFileName()
            try {
                [System.IO.File]::WriteAllText($tempFile, $cleaned)
                $certutilOut = certutil -dump $tempFile 2>&1
                $parsedCertUtil = ConvertFrom-CertUtilCsrOutput -CertUtilOutput $certutilOut
                if ($parsedCertUtil.Decoded) {
                    $decodedSuccessfully = $true
                    $sigValid = $parsedCertUtil.SignatureValid
                    $subjectDn = $parsedCertUtil.Subject
                    $keySize = $parsedCertUtil.KeySizeBits
                    $keyAlgorithm = $parsedCertUtil.KeyAlgorithm
                    $sigAlgorithm = $parsedCertUtil.SignatureAlgorithm
                    $sigAlgorithmOid = $parsedCertUtil.SignatureAlgorithmOid
                    foreach ($item in $parsedCertUtil.SanList) { $sanList.Add($item) }
                    foreach ($item in $parsedCertUtil.UpnSans) { $upnSans.Add($item) }
                    foreach ($item in $parsedCertUtil.ExtensionList) { $extensionList.Add($item) }
                    foreach ($item in $parsedCertUtil.Violations) { $violations.Add($item) }
                }
            } finally {
                if (Test-Path $tempFile) { Remove-Item -Path $tempFile -Force -ErrorAction SilentlyContinue }
            }
        }

        # If all decoding engines failed, flag parsing failure
        if (-not $decodedSuccessfully) {
            $violations.Add("CSR format error: Unable to decode PKCS#10 Certificate Request stream.")
        }

        # ---------------------------------------------------------
        # Policy & Cryptographic Enforcement Rules
        # ---------------------------------------------------------

        # 1. Signature Validity
        if ($decodedSuccessfully -and -not $sigValid) {
            # Violation already recorded if caught during signature check
            if (-not ($violations -match 'Cryptographic signature check failed')) {
                $violations.Add("Cryptographic signature check failed: Signature does not match public key.")
            }
        }

        # 2. Key Length & Algorithm
        $isRsa = ($keyAlgorithm -match 'RSA' -or $keyAlgorithm -match '1.2.840.113549.1.1.1')
        $isEcc = ($keyAlgorithm -match 'ECC' -or $keyAlgorithm -match 'ECDSA' -or $keyAlgorithm -match '1.2.840.10045.2.1')

        if ($isRsa) {
            if ($keySize -lt $MinRsaKeySize) {
                $violations.Add("Insufficient RSA Key Length: Detected $keySize bits, required minimum is $MinRsaKeySize bits.")
            } elseif ($keySize -lt 3072) {
                $warnings.Add("RSA key size is $keySize bits. NIST and BSI recommend 3072 bits or higher for long-term assurance.")
            }
        } elseif ($isEcc) {
            if ($keySize -lt $MinEccKeySize) {
                $violations.Add("Insufficient ECC Key Length: Detected $keySize bits, required minimum is $MinEccKeySize bits.")
            }
        } else {
            if ($decodedSuccessfully) {
                $warnings.Add("Unrecognized or non-standard key algorithm: '$keyAlgorithm'.")
            }
        }

        # Build Parsed Subject Table early so SAN checks can inspect Subject CN bindings
        $parsedSubject = Parse-DistinguishedName -DnString $subjectDn
        $commonName = if ($parsedSubject.Contains('CN')) { $parsedSubject['CN'] } else { $null }

        # 3. Signature Hash Algorithm
        if (-not $sigAlgorithmOid -and $sigAlgOidMap.ContainsKey($sigAlgorithm)) {
            $sigAlgorithmOid = $sigAlgOidMap[$sigAlgorithm]
        }

        $isForbiddenSigAlg = $false
        foreach ($forbidden in $ForbiddenSignatureAlgorithms) {
            if ([string]::IsNullOrWhiteSpace($forbidden)) { continue }
            $trimmedForbidden = $forbidden.Trim()
            if ($trimmedForbidden -match '^[0-9]+(?:\.[0-9]+)+$') {
                $matchedForbidden = ($sigAlgorithm -ieq $trimmedForbidden) -or ($sigAlgorithmOid -and $sigAlgorithmOid -ieq $trimmedForbidden)
            } else {
                $escapedForbidden = [regex]::Escape($trimmedForbidden)
                $matchedForbidden = ($sigAlgorithm -match $escapedForbidden) -or ($sigAlgorithmOid -and $sigAlgorithmOid -match $escapedForbidden)
            }
            if ($matchedForbidden) {
                $violations.Add("Forbidden Signature Algorithm: '$sigAlgorithm' uses broken or deprecated cryptographic primitives.")
                $isForbiddenSigAlg = $true
                break
            }
        }

        $effectiveAllowedSigAlgs = @($AllowedSignatureAlgorithms | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        if ($decodedSuccessfully -and -not $isForbiddenSigAlg -and $effectiveAllowedSigAlgs.Count -gt 0) {
            $isAllowedSigAlg = $false
            foreach ($allowed in $effectiveAllowedSigAlgs) {
                $trimmedAllowed = $allowed.Trim()
                if ($sigAlgorithm -ieq $trimmedAllowed -or ($sigAlgorithmOid -and $sigAlgorithmOid -ieq $trimmedAllowed)) {
                    $isAllowedSigAlg = $true
                    break
                }
            }
            if (-not $isAllowedSigAlg) {
                $violations.Add("Disallowed Signature Algorithm: '$sigAlgorithm' is not in the permitted AllowedSignatureAlgorithms list.")
            }
        }

        $effectiveRequireSan = $RequireSan -or $Strict
        $effectiveDisallowWildcardSan = $DisallowWildcardSan -or $Strict
        $effectiveDisallowUpnSan = $DisallowUpnSan -or $Strict

        # 4. Subject Alternative Name (SAN) Enforcement
        if ($effectiveRequireSan -and $sanList.Count -eq 0) {
            $violations.Add("Missing Subject Alternative Name (SAN): RFC 5280 / CA/Browser Forum rules require SAN extension for TLS endpoints.")
        }

        # 5. Wildcard Domain Enforcement
        if ($effectiveDisallowWildcardSan) {
            foreach ($san in $sanList) {
                if ($san -match '\*\.') {
                    $violations.Add("Disallowed Wildcard SAN: '$san' violates strict hostname naming policy.")
                }
            }
        }

        # 6. UPN otherName (1.3.6.1.4.1.311.20.2.3) / ESC1 Anti-Spoofing Policy
        foreach ($upn in $upnSans) {
            if ($upn -eq '<malformed>') { continue }
            $hasCnMismatch = (-not [string]::IsNullOrWhiteSpace($commonName)) -and ($commonName -ine $upn)
            if ($effectiveDisallowUpnSan) {
                if ($hasCnMismatch) {
                    $violations.Add("Disallowed UPN SAN (ESC1 spoofing risk): 'UPN: $upn' (OID 1.3.6.1.4.1.311.20.2.3) is prohibited and conflicts with Subject CN '$commonName'.")
                } else {
                    $violations.Add("Disallowed UPN SAN (ESC1 spoofing risk): 'UPN: $upn' (OID 1.3.6.1.4.1.311.20.2.3) is prohibited by policy.")
                }
            } else {
                if ($hasCnMismatch) {
                    $warnings.Add("Potential ESC1 UPN SAN spoofing indicator: CSR combines Subject CN '$commonName' with UPN otherName '$upn' (OID 1.3.6.1.4.1.311.20.2.3). Re-run with -DisallowUpnSan or -Strict to enforce rejection.")
                } else {
                    $warnings.Add("UPN Subject Alternative Name detected: 'UPN: $upn' (OID 1.3.6.1.4.1.311.20.2.3). Verify template subject-to-SAN binding (ESC1 mitigation).")
                }
            }
        }

        $result = [PSCustomObject]@{
            Source                  = $SourcePath
            IsValid                 = ($violations.Count -eq 0)
            SignatureValid          = $sigValid
            Sha256Fingerprint       = $sha256Fingerprint
            Subject                 = $subjectDn
            ParsedSubject           = $parsedSubject
            CommonName              = if ($parsedSubject.Contains('CN')) { $parsedSubject['CN'] } else { $null }
            KeyAlgorithm            = $keyAlgorithm
            KeySizeBits             = $keySize
            SignatureAlgorithm      = $sigAlgorithm
            SubjectAlternativeNames = @($sanList)
            Extensions              = @($extensionList)
            Violations              = @($violations)
            Warnings                = @($warnings)
        }

        return $result
    }
}

process {
    $results = New-Object System.Collections.Generic.List[PSCustomObject]

    if ($PSCmdlet.ParameterSetName -eq 'ByContent') {
        $res = Test-CsrStringContent -RawText $Content -SourcePath 'InlineContent'
        $results.Add($res)
    } else {
        foreach ($filePath in $Path) {
            $resolvedPaths = Resolve-Path -Path $filePath -ErrorAction SilentlyContinue
            if (-not $resolvedPaths) {
                $errObj = [PSCustomObject]@{
                    Source            = $filePath
                    IsValid           = $false
                    SignatureValid    = $false
                    Sha256Fingerprint = $null
                    Subject           = $null
                    ParsedSubject     = @{}
                    CommonName        = $null
                    KeyAlgorithm      = 'Unknown'
                    KeySizeBits       = 0
                    SignatureAlgorithm= 'Unknown'
                    SubjectAlternativeNames = @()
                    Extensions        = @()
                    Violations        = @("File not found: '$filePath'")
                    Warnings          = @()
                }
                $results.Add($errObj)
                continue
            }

            foreach ($rPath in $resolvedPaths) {
                $rawText = [System.IO.File]::ReadAllText($rPath.Path)
                $res = Test-CsrStringContent -RawText $rawText -SourcePath $rPath.Path
                $results.Add($res)
            }
        }
    }

    $hasViolations = $false
    foreach ($r in $results) {
        if (-not $r.IsValid) {
            $hasViolations = $true
            foreach ($v in $r.Violations) {
                Write-Warning "CSR Validation Violation [$($r.Source)]: $v"
            }
        }
    }

    $global:LASTEXITCODE = if ($hasViolations) { 1 } else { 0 }

    if ($AsJson) {
        $results | ConvertTo-Json -Depth 6
    } else {
        $results
    }
}
