param(
  [string]$BaseUrl = "http://127.0.0.1:3000"
)

function Pass($msg) { Write-Host "PASS: $msg" }
function Fail($msg) { Write-Host "FAIL: $msg"; exit 1 }

function InvokeJson($Method, $Url, $BodyObj = $null, $Headers = $null) {
  try {
    if ($null -ne $BodyObj) {
      $json = $BodyObj | ConvertTo-Json
      return Invoke-RestMethod -Method $Method -Uri $Url -ContentType "application/json" -Body $json -Headers $Headers
    } else {
      return Invoke-RestMethod -Method $Method -Uri $Url -Headers $Headers
    }
  } catch {
    # PowerShell puts server JSON error into ErrorDetails.Message
    $details = $_.ErrorDetails.Message
    if ([string]::IsNullOrWhiteSpace($details)) { $details = $_.Exception.Message }
    throw $details
  }
}

# --- Chunk 1: /health ---
$health = InvokeJson "Get" "$BaseUrl/health"
if ($health.status -ne "ok") { Fail "/health did not return status=ok" }
Pass "Chunk 1: /health"

# --- Chunk 2: /register ---
$rand = Get-Random -Minimum 1000 -Maximum 9999
$username = "testuser$rand"
$password = "Password123!"

$reg = InvokeJson "Post" "$BaseUrl/register" @{ username = $username; password = $password }
if (-not $reg.id -or $reg.username -ne $username) { Fail "register failed" }
Pass "Chunk 2: /register success"

try {
  InvokeJson "Post" "$BaseUrl/register" @{ username = $username; password = $password } | Out-Null
  Fail "duplicate register should fail"
} catch {
  if ($_ -notmatch "username already exists") { Fail "duplicate register wrong error: $_" }
  Pass "Chunk 2: duplicate username -> 409"
}

try {
  InvokeJson "Post" "$BaseUrl/register" @{ username = "JJ"; password = $password } | Out-Null
  Fail "invalid username should fail"
} catch {
  if ($_ -notmatch "username must be 3\.\.32") { Fail "invalid username wrong error: $_" }
  Pass "Chunk 2: invalid username rejected"
}

# --- Chunk 3: /login ---
$login = InvokeJson "Post" "$BaseUrl/login" @{ username = $username; password = $password }
if ([string]::IsNullOrWhiteSpace($login.access_token) -or [string]::IsNullOrWhiteSpace($login.refresh_token)) {
  Fail "login did not return tokens"
}
$token = $login.access_token
Pass "Chunk 3: /login returns access + refresh"

try {
  InvokeJson "Post" "$BaseUrl/login" @{ username = $username; password = "wrongwrong1!" } | Out-Null
  Fail "wrong password should fail"
} catch {
  if ($_ -notmatch "invalid credentials") { Fail "wrong password wrong error: $_" }
  Pass "Chunk 3: wrong password rejected"
}

# --- Chunk 4: /me protected ---
$me = InvokeJson "Get" "$BaseUrl/me" $null @{ Authorization = "Bearer $token" }
if ($me.username -ne $username) { Fail "/me returned wrong user" }
Pass "Chunk 4: /me with token"

try {
  InvokeJson "Get" "$BaseUrl/me" | Out-Null
  Fail "/me without token should fail"
} catch {
  if ($_ -notmatch "missing Authorization header") { Fail "missing auth wrong error: $_" }
  Pass "Chunk 4: /me without token rejected"
}

# --- Chunk 5: /file/upload ---
"hello upload test" | Out-File -Encoding utf8 .\sample_test.txt

# Upload with curl.exe (multipart is easiest with curl)
$uploadJson = & curl.exe -s -X POST "$BaseUrl/file/upload" -H "Authorization: Bearer $token" -F "file=@sample_test.txt"
$upload = $uploadJson | ConvertFrom-Json

if ([string]::IsNullOrWhiteSpace($upload.id)) { Fail "upload did not return id. Raw: $uploadJson" }
Pass "Chunk 5: upload returns id"

# File should exist on disk
$uploadedPath = Join-Path ".\data\uploads" $upload.id
if (-not (Test-Path $uploadedPath)) { Fail "uploaded file not found on disk: $uploadedPath" }
Pass "Chunk 5: uploaded file exists on disk"

# Upload without auth should fail
$uploadNoAuthJson = & curl.exe -s -X POST "$BaseUrl/file/upload" -F "file=@sample_test.txt"
if ($uploadNoAuthJson -notmatch "missing Authorization header") {
  Fail "upload without auth wrong response: $uploadNoAuthJson"
}
Pass "Chunk 5: upload without token rejected"

# --- Chunk 6: /file/{id} download (streaming + permission) ---
"DOWNLOAD TEST - RJJ - $(Get-Date)" | Out-File -Encoding utf8 .\dl_test_ps1.txt

# Upload a file to later download
$uploadJson2 = & curl.exe -s -X POST "$BaseUrl/file/upload" -H "Authorization: Bearer $token" -F "file=@dl_test_ps1.txt"
$upload2 = $uploadJson2 | ConvertFrom-Json
$fid = $upload2.id
if ([string]::IsNullOrWhiteSpace($fid)) { Fail "Chunk 6: upload for download test failed. Raw: $uploadJson2" }
Pass "Chunk 6: prepared file id for download"

# Download with owner token
& curl.exe -s -L -o .\downloaded_dl_test_ps1.txt -H "Authorization: Bearer $token" "$BaseUrl/file/$fid"
$downloaded = Get-Content .\downloaded_dl_test_ps1.txt -Raw
$original = Get-Content .\dl_test_ps1.txt -Raw
if ($downloaded -ne $original) { Fail "Chunk 6: downloaded content mismatch" }
Pass "Chunk 6: owner download ok (content matches)"

# Create a second user and ensure access is denied (404 anti-leak)
$u2 = "other$(Get-Random -Minimum 1000 -Maximum 9999)"
InvokeJson "Post" "$BaseUrl/register" @{ username = $u2; password = "Password123!" } | Out-Null
$loginOther = InvokeJson "Post" "$BaseUrl/login" @{ username = $u2; password = "Password123!" }
$tokenOther = $loginOther.access_token

$respHeaders = & curl.exe -s -i -H "Authorization: Bearer $tokenOther" "$BaseUrl/file/$fid"
if ($respHeaders -notmatch "404 Not Found") { Fail "Chunk 6: other user should get 404. Raw: $respHeaders" }
Pass "Chunk 6: other user denied with 404 (anti-leak)"


# --- Chunk 7: Share + Revoke ---
"SHARE TEST - $(Get-Date)" | Out-File -Encoding utf8 .\share_test_ps1.txt

# Upload a file as owner (current $token belongs to the main test user)
$up7Json = & curl.exe -s -X POST "$BaseUrl/file/upload" -H "Authorization: Bearer $token" -F "file=@share_test_ps1.txt"
$up7 = $up7Json | ConvertFrom-Json
$fid7 = $up7.id
if ([string]::IsNullOrWhiteSpace($fid7)) { Fail "Chunk 7: upload failed. Raw: $up7Json" }
Pass "Chunk 7: prepared file for sharing"

# Create another user to share with
$shareUser = "alice2$(Get-Random -Minimum 1000 -Maximum 9999)"
InvokeJson "Post" "$BaseUrl/register" @{ username = $shareUser; password = "Password123!" } | Out-Null
$loginShare = InvokeJson "Post" "$BaseUrl/login" @{ username = $shareUser; password = "Password123!" }
$tokenShare = $loginShare.access_token
if ([string]::IsNullOrWhiteSpace($tokenShare)) { Fail "Chunk 7: other user login failed" }

# Before sharing: other user download should be 404
$h1 = & curl.exe -s -i -H "Authorization: Bearer $tokenShare" "$BaseUrl/file/$fid7"
if ($h1 -notmatch "404 Not Found") { Fail "Chunk 7: expected 404 before share. Raw: $h1" }
Pass "Chunk 7: other user denied before share (404)"

# Share with other user
$shareResp = InvokeJson "Post" "$BaseUrl/file/$fid7/share" @{ username = $shareUser } @{ Authorization = "Bearer $token" }
if ($shareResp.shared_with -ne $shareUser) { Fail "Chunk 7: share response mismatch" }
Pass "Chunk 7: share succeeded"

# After sharing: other user should be able to download and content should match
& curl.exe -s -L -o .\shared_download_ps1.txt -H "Authorization: Bearer $tokenShare" "$BaseUrl/file/$fid7"
$sharedDownloaded = Get-Content .\shared_download_ps1.txt -Raw
$sharedOriginal = Get-Content .\share_test_ps1.txt -Raw
if ($sharedDownloaded -ne $sharedOriginal) { Fail "Chunk 7: shared user download content mismatch" }
Pass "Chunk 7: shared user can download (content matches)"

# Revoke share
$revokeResp = InvokeJson "Delete" "$BaseUrl/file/$fid7/share/$shareUser" $null @{ Authorization = "Bearer $token" }
if ($revokeResp.revoked_from -ne $shareUser) { Fail "Chunk 7: revoke response mismatch" }
Pass "Chunk 7: revoke succeeded"

# After revoke: other user download should go back to 404
$h2 = & curl.exe -s -i -H "Authorization: Bearer $tokenShare" "$BaseUrl/file/$fid7"
if ($h2 -notmatch "404 Not Found") { Fail "Chunk 7: expected 404 after revoke. Raw: $h2" }
Pass "Chunk 7: other user denied after revoke (404)"


# --- Chunk 8: Public toggle + public download ---
"PUBLIC TEST - $(Get-Date)" | Out-File -Encoding utf8 .\public_test_ps1.txt

# Upload file
$up8Json = & curl.exe -s -X POST "$BaseUrl/file/upload" -H "Authorization: Bearer $token" -F "file=@public_test_ps1.txt"
$up8 = $up8Json | ConvertFrom-Json
$fid8 = $up8.id
if ([string]::IsNullOrWhiteSpace($fid8)) { Fail "Chunk 8: upload failed. Raw: $up8Json" }
Pass "Chunk 8: prepared file for public toggle"

# Public download BEFORE toggle should be 404
$pub1 = & curl.exe -s -i "$BaseUrl/file/public/$fid8"
if ($pub1 -notmatch "404 Not Found") { Fail "Chunk 8: expected 404 before public toggle. Raw: $pub1" }
Pass "Chunk 8: public download denied before toggle (404)"

# Toggle public ON
$toggleOn = InvokeJson "Post" "$BaseUrl/file/$fid8/public" $null @{ Authorization = "Bearer $token" }
if ($toggleOn.is_public -ne $true) { Fail "Chunk 8: toggle ON failed" }
Pass "Chunk 8: public toggle ON succeeded"

# Public download should work now and content must match
& curl.exe -s -L -o .\public_download_ps1.txt "$BaseUrl/file/public/$fid8"
$pubDownloaded = Get-Content .\public_download_ps1.txt -Raw
$pubOriginal = Get-Content .\public_test_ps1.txt -Raw
if ($pubDownloaded -ne $pubOriginal) { Fail "Chunk 8: public download content mismatch" }
Pass "Chunk 8: public download works (content matches)"

# Toggle public OFF
$toggleOff = InvokeJson "Delete" "$BaseUrl/file/$fid8/public" $null @{ Authorization = "Bearer $token" }
if ($toggleOff.is_public -ne $false) { Fail "Chunk 8: toggle OFF failed" }
Pass "Chunk 8: public toggle OFF succeeded"

# Public download AFTER toggle should be 404 again
$pub2 = & curl.exe -s -i "$BaseUrl/file/public/$fid8"
if ($pub2 -notmatch "404 Not Found") { Fail "Chunk 8: expected 404 after public toggle OFF. Raw: $pub2" }
Pass "Chunk 8: public download denied after toggle OFF (404)"
