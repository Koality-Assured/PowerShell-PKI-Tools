# Pester Tests for PKI Validation Utilities

Describe "PKI Validation Module Tests" {
    BeforeAll {
        $here = $PSScriptRoot
        $repoRoot = Split-Path -Parent $here
        $validationDir = Join-Path $repoRoot "Validation"
        $fixturesDir = Join-Path $here "fixtures"
    }

    Context "Test-CsrRequest.ps1" {
        BeforeAll {
            $csrScript = Join-Path $validationDir "Test-CsrRequest.ps1"
        }

        It "Script file exists" {
            Test-Path $csrScript | Should -Be $true
        }

        It "Validates a compliant 2048-bit RSA CSR with SANs" {
            $fixture = Join-Path $fixturesDir "valid_rsa2048.req"
            $result = & $csrScript -Path $fixture
            $result.IsValid | Should -Be $true
            $result.SignatureValid | Should -Be $true
            $result.KeySizeBits | Should -Be 2048
            $result.KeyAlgorithm | Should -Match "RSA"
            $result.SubjectAlternativeNames.Count | Should -BeGreaterThan 0
            $result.Violations.Count | Should -Be 0
        }

        It "Validates a compliant 4096-bit RSA CSR" {
            $fixture = Join-Path $fixturesDir "valid_rsa4096.req"
            $result = & $csrScript -Path $fixture
            $result.IsValid | Should -Be $true
            $result.SignatureValid | Should -Be $true
            $result.KeySizeBits | Should -Be 4096
            $result.KeyAlgorithm | Should -Match "RSA"
            $result.Violations.Count | Should -Be 0
        }

        It "Validates a compliant ECC P-384 CSR" {
            $fixture = Join-Path $fixturesDir "valid_ecc384.req"
            $result = & $csrScript -Path $fixture
            $result.IsValid | Should -Be $true
            $result.SignatureValid | Should -Be $true
            $result.KeySizeBits | Should -Be 384
            $result.KeyAlgorithm | Should -Match "ECC|ECDSA"
            $result.Violations.Count | Should -Be 0
        }

        It "Rejects a weak 1024-bit RSA key" {
            $fixture = Join-Path $fixturesDir "weak_rsa1024.req"
            $result = & $csrScript -Path $fixture -MinRsaKeySize 2048
            $result.IsValid | Should -Be $false
            ($result.Violations -join ' ') | Should -Match "Insufficient RSA Key Length"
        }

        It "Rejects a CSR missing required Subject Alternative Names" {
            $fixture = Join-Path $fixturesDir "no_san.req"
            $result = & $csrScript -Path $fixture -RequireSan
            $result.IsValid | Should -Be $false
            ($result.Violations -join ' ') | Should -Match "Missing Subject Alternative Name"
        }

        It "Rejects a wildcard SAN when wildcard policy is enforced" {
            $fixture = Join-Path $fixturesDir "wildcard_san.req"
            $result = & $csrScript -Path $fixture -DisallowWildcardSan
            $result.IsValid | Should -Be $false
            ($result.Violations -join ' ') | Should -Match "Disallowed Wildcard SAN"
        }

        It "Rejects a corrupted signature CSR" {
            $fixture = Join-Path $fixturesDir "corrupted_signature.req"
            $result = & $csrScript -Path $fixture
            $result.IsValid | Should -Be $false
            $result.SignatureValid | Should -Be $false
        }

        It "Rejects a valid-ASN.1 PKCS#10 CSR with a tampered signature" {
            $fixture = Join-Path $fixturesDir "tampered_sig_valid_asn1.req"
            $result = & $csrScript -Path $fixture
            $result.IsValid | Should -Be $false
            $result.SignatureValid | Should -Be $false
            $result.KeySizeBits | Should -Be 2048
            ($result.Violations -join ' ') | Should -Match "Cryptographic signature check failed"
        }

        It "Rejects a CSR whose signature algorithm is omitted from AllowedSignatureAlgorithms" {
            $rsaFixture = Join-Path $fixturesDir "valid_rsa2048.req"
            $rsaRejected = & $csrScript -Path $rsaFixture -AllowedSignatureAlgorithms @('sha384RSA')
            $rsaRejected.IsValid | Should -Be $false
            ($rsaRejected.Violations -join ' ') | Should -Match "Disallowed Signature Algorithm"

            $eccFixture = Join-Path $fixturesDir "valid_ecc384.req"
            $eccRejected = & $csrScript -Path $eccFixture -AllowedSignatureAlgorithms @('sha256RSA')
            $eccRejected.IsValid | Should -Be $false
            ($eccRejected.Violations -join ' ') | Should -Match "Disallowed Signature Algorithm"

            $oidAccepted = & $csrScript -Path $rsaFixture -AllowedSignatureAlgorithms @('1.2.840.113549.1.1.11')
            $oidAccepted.IsValid | Should -Be $true
            $oidAccepted.Violations.Count | Should -Be 0
        }

        It "Uses exact OID matching for ForbiddenSignatureAlgorithms without false prefix matches" {
            $rsaFixture = Join-Path $fixturesDir "valid_rsa2048.req"
            $notForbidden = & $csrScript -Path $rsaFixture -ForbiddenSignatureAlgorithms @('1.2.840.113549.1.1.1')
            $notForbidden.IsValid | Should -Be $true
            $notForbidden.Violations.Count | Should -Be 0

            $exactForbidden = & $csrScript -Path $rsaFixture -ForbiddenSignatureAlgorithms @('1.2.840.113549.1.1.11')
            $exactForbidden.IsValid | Should -Be $false
            ($exactForbidden.Violations -join ' ') | Should -Match "Forbidden Signature Algorithm"
        }

        It "Flags UPN otherName SAN (1.3.6.1.4.1.311.20.2.3) ESC1 spoofing indicator in warnings by default" {
            $fixture = Join-Path $fixturesDir "upn_san_spoof.req"
            $result = & $csrScript -Path $fixture
            $result.IsValid | Should -Be $true
            ($result.SubjectAlternativeNames -contains "UPN: administrator@corp.example.com") | Should -Be $true
            ($result.Warnings -join ' ') | Should -Match "ESC1"
            ($result.Warnings -join ' ') | Should -Match "1\.3\.6\.1\.4\.1\.311\.20\.2\.3"
        }

        It "Rejects a UPN otherName SAN CSR when -DisallowUpnSan is enforced" {
            $fixture = Join-Path $fixturesDir "upn_san_spoof.req"
            $result = & $csrScript -Path $fixture -DisallowUpnSan
            $result.IsValid | Should -Be $false
            ($result.Violations -join ' ') | Should -Match "Disallowed UPN SAN"
        }

        It "Rejects a UPN otherName SAN CSR when -Strict is enforced" {
            $fixture = Join-Path $fixturesDir "upn_san_spoof.req"
            $result = & $csrScript -Path $fixture -Strict
            $result.IsValid | Should -Be $false
            ($result.Violations -join ' ') | Should -Match "Disallowed UPN SAN"
        }

        It "Supports JSON output flag" {
            $fixture = Join-Path $fixturesDir "valid_rsa2048.req"
            $json = & $csrScript -Path $fixture -AsJson
            $json | Should -Match '"IsValid":\s*true'
        }

        It "Parses UPN SAN, Subject, key size, and signature OID cleanly via certutil fallback on upn_san_spoof.req" {
            $fixture = Join-Path $fixturesDir "upn_san_spoof.req"
            $result = & $csrScript -Path $fixture -Decoder CertUtil
            $result.IsValid | Should -Be $true
            $result.SignatureValid | Should -Be $true
            $result.Subject | Should -Be "CN=lowpriv-user.corp.example.com"
            $result.KeySizeBits | Should -Be 2048
            $result.KeyAlgorithm | Should -Match "RSA"
            $result.SignatureAlgorithm | Should -Be "sha256RSA"
            ($result.SubjectAlternativeNames -contains "UPN: administrator@corp.example.com") | Should -Be $true
            ($result.Warnings -join ' ') | Should -Match "ESC1"

            $rejectedUpn = & $csrScript -Path $fixture -Decoder CertUtil -DisallowUpnSan
            $rejectedUpn.IsValid | Should -Be $false
            ($rejectedUpn.Violations -join ' ') | Should -Match "Disallowed UPN SAN"

            $rejectedStrict = & $csrScript -Path $fixture -Decoder CertUtil -Strict
            $rejectedStrict.IsValid | Should -Be $false
            ($rejectedStrict.Violations -join ' ') | Should -Match "Disallowed UPN SAN"

            $oidAccepted = & $csrScript -Path $fixture -Decoder CertUtil -AllowedSignatureAlgorithms @('1.2.840.113549.1.1.11')
            $oidAccepted.IsValid | Should -Be $true

            $algRejected = & $csrScript -Path $fixture -Decoder CertUtil -AllowedSignatureAlgorithms @('sha384RSA')
            $algRejected.IsValid | Should -Be $false
            ($algRejected.Violations -join ' ') | Should -Match "Disallowed Signature Algorithm"
        }

        It "Detects tampered signatures and ECC P-384 / multi-RDN Subject cleanly via certutil fallback" {
            $eccFixture = Join-Path $fixturesDir "valid_ecc384.req"
            $eccResult = & $csrScript -Path $eccFixture -Decoder CertUtil
            $eccResult.IsValid | Should -Be $true
            $eccResult.KeySizeBits | Should -Be 384
            $eccResult.KeyAlgorithm | Should -Match "ECC|ECDSA"
            $eccResult.SignatureAlgorithm | Should -Be "sha384ECDSA"
            $eccResult.CommonName | Should -Be "ecc-endpoint.corp.example.com"

            $tamperedFixture = Join-Path $fixturesDir "tampered_sig_valid_asn1.req"
            $tamperedResult = & $csrScript -Path $tamperedFixture -Decoder CertUtil
            $tamperedResult.IsValid | Should -Be $false
            $tamperedResult.SignatureValid | Should -Be $false
            $tamperedResult.KeySizeBits | Should -Be 2048
            ($tamperedResult.Violations -join ' ') | Should -Match "Cryptographic signature check failed"
        }

        It "Validates malformed/control-char UPN/DNS SANs and unmapped signature OIDs in certutil parser" {
            $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($csrScript, [ref]$null, [ref]$errors)
            $errors.Count | Should -Be 0
            $fnAst = $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'ConvertFrom-CertUtilCsrOutput' }, $true) | Select-Object -First 1
            $fnAst | Should -Not -Be $null
            . ([scriptblock]::Create($fnAst.Extent.Text))

            $syntheticOutput = @(
                "PKCS10 Certificate Request:",
                "Version: 1",
                "Subject:",
                "    CN=app01.corp.example.com",
                "  Name Hash(sha1): 0000",
                "Public Key Algorithm:",
                "    Algorithm ObjectId: 1.2.840.113549.1.1.1 RSA (RSA_SIGN)",
                "Public Key Length: 2048 bits",
                "Certificate Extensions: 1",
                "    2.5.29.17: Flags = 0, Length = 32",
                "    Subject Alternative Name",
                "        DNS Name=bad`0host.corp.example.com",
                "        Other Name:",
                "             Principal Name=admin`0@corp.example.com",
                "        Other Name:",
                "             Principal Name=",
                "Signature Algorithm:",
                "    Algorithm ObjectId: 1.2.840.113549.1.1.99",
                "    Algorithm Parameters:",
                "Signature matches Public Key"
            )

            $parsed = ConvertFrom-CertUtilCsrOutput -CertUtilOutput $syntheticOutput
            $parsed.Decoded | Should -Be $true
            $parsed.SignatureValid | Should -Be $true
            $parsed.SignatureAlgorithmOid | Should -Be "1.2.840.113549.1.1.99"
            $parsed.SignatureAlgorithm | Should -Be "1.2.840.113549.1.1.99"
            ($parsed.UpnSans -contains "<malformed>") | Should -Be $true
            ($parsed.Violations -join ' ') | Should -Match "Malformed DNS Subject Alternative Name"
            ($parsed.Violations -join ' ') | Should -Match "Malformed UPN Subject Alternative Name"
        }

        It "Unwraps both MethodInvocationException and TargetInvocationException in .NET CSR decoder catch block" {
            $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($csrScript, [ref]$null, [ref]$errors)
            $errors.Count | Should -Be 0
            $fnAst = $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Test-CsrStringContent' }, $true) | Select-Object -First 1
            $fnAst | Should -Not -Be $null
            $unwrapWhileAst = $fnAst.FindAll({ param($node) $node -is [System.Management.Automation.Language.WhileStatementAst] -and $node.Condition.Extent.Text -match '\$innerEx' }, $true) | Select-Object -First 1
            $unwrapWhileAst | Should -Not -Be $null

            $cryptoEx = New-Object System.Security.Cryptography.CryptographicException("Invalid signature")
            $tieEx = New-Object System.Reflection.TargetInvocationException("Invocation failed", $cryptoEx)
            $mieEx = New-Object System.Management.Automation.MethodInvocationException("Method invocation failed", $tieEx)

            $innerEx = $mieEx
            . ([scriptblock]::Create($unwrapWhileAst.Extent.Text))
            ($innerEx -is [System.Security.Cryptography.CryptographicException]) | Should -Be $true

            $innerEx = $tieEx
            . ([scriptblock]::Create($unwrapWhileAst.Extent.Text))
            ($innerEx -is [System.Security.Cryptography.CryptographicException]) | Should -Be $true

            $otherEx = New-Object System.InvalidOperationException("Non-wrapper error", $cryptoEx)
            $innerEx = $otherEx
            . ([scriptblock]::Create($unwrapWhileAst.Extent.Text))
            ($innerEx -is [System.InvalidOperationException]) | Should -Be $true
        }
    }

    Context "Test-TlsCipherSupport.ps1" {
        BeforeAll {
            $tlsScript = Join-Path $validationDir "Test-TlsCipherSupport.ps1"
        }

        It "Script file exists" {
            Test-Path $tlsScript | Should -Be $true
        }

        It "Validates parameter block schema" {
            $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($tlsScript, [ref]$null, [ref]$errors)
            $errors.Count | Should -Be 0
            $ast.ParamBlock | Should -Not -Be $null
        }
    }
}
