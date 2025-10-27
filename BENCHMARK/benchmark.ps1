# ===================================================================
# 1. DYNAMIC CONFIGURATION (User Input)
# ===================================================================

$Modes = @("ECB", "CBC", "CFB", "OFB", "CTR", "XTS", "CCM", "GCM")

# Step 1: Enter path to .exe file
$ToolPath = Read-Host -Prompt "Enter path to the .exe file (e.g., .\AES_TOOLS.exe)"
if (-not (Test-Path $ToolPath)) {
    Write-Host "ERROR: File not found at '$ToolPath'. Please check the path." -ForegroundColor Red
    return
}
Write-Host "Using file: $ToolPath" -ForegroundColor Green

# Step 2: Select payload files
$AllPayloads = @("1kb.bin", "4kb.bin", "16kb.bin", "256kb.bin", "1mb.bin", "8mb.bin")
$PayloadsToTest = @()

Write-Host "Select benchmark range:"
Write-Host "  1) Run ALL payloads (full benchmark)"
Write-Host "  2) Run ONE payload only (quick test)"
$scopeChoice = Read-Host -Prompt "Enter your choice (1 or 2)"

if ($scopeChoice -eq "1") {
    $PayloadsToTest = $AllPayloads
    Write-Host "Selected: Run all $($AllPayloads.Count) payloads." -ForegroundColor Green
} elseif ($scopeChoice -eq "2") {
    $singlePayload = Read-Host -Prompt "Enter payload file name (e.g., 1mb.bin)"
    if (-not (Test-Path $singlePayload)) {
        Write-Host "ERROR: Payload file '$singlePayload' not found. Please check again." -ForegroundColor Red
        return
    }
    $PayloadsToTest = @($singlePayload)
    Write-Host "Selected: Run only $singlePayload" -ForegroundColor Green
} else {
    Write-Host "ERROR: Invalid choice. Exiting." -ForegroundColor Red
    return
}

# Step 3: Select modes to test
$ModesToTest = @()

Write-Host "Select modes to test:"
Write-Host "  1) Run ALL modes"
Write-Host "  2) Run ONE mode only"
$modeChoice = Read-Host -Prompt "Enter your choice (1 or 2)"

if ($modeChoice -eq "1") {
    $ModesToTest = $Modes
    Write-Host "Selected: Run all $($Modes.Count) modes." -ForegroundColor Green
} elseif ($modeChoice -eq "2") {
    $singleMode = Read-Host -Prompt "Enter mode name (e.g., GCM)"
    $singleMode = $singleMode.ToUpper()
    if ($Modes -notcontains $singleMode) {
        Write-Host "ERROR: Mode '$singleMode' is not valid. Valid modes are: $($Modes -join ', ')" -ForegroundColor Red
        return
    }
    $ModesToTest = @($singleMode)
    Write-Host "Selected: Run only $singleMode" -ForegroundColor Green
} else {
    Write-Host "ERROR: Invalid choice. Exiting." -ForegroundColor Red
    return
}

# Step 4: Enter number of statistical runs (N)
[int]$N_Runs = 0
while ($N_Runs -le 0) {
    try {
        $N_Runs = [int](Read-Host -Prompt "Enter the number of statistical runs (N) (e.g., 30)")
        if ($N_Runs -le 0) { Write-Host "Please enter a number greater than 0." -ForegroundColor Red }
    } catch {
        Write-Host "Invalid input. Please enter a whole number." -ForegroundColor Red
    }
}
Write-Host "Selected: $N_Runs statistical runs." -ForegroundColor Green

# Step 5: Define output file path
$OutputDirectory = Read-Host -Prompt "Enter the output directory (e.g., .\results)"
if (-not (Test-Path $OutputDirectory)) {
    Write-Host "Directory not found. Creating it..." -ForegroundColor Yellow
    try {
        New-Item -ItemType Directory -Path $OutputDirectory -ErrorAction Stop | Out-Null
        Write-Host "Directory '$OutputDirectory' created." -ForegroundColor Green
    } catch {
        Write-Host "ERROR: Could not create directory '$OutputDirectory'. Exiting." -ForegroundColor Red
        return
    }
} else {
    Write-Host "Using directory: $OutputDirectory" -ForegroundColor Green
}

$OutputFilename = Read-Host -Prompt "Enter the output filename (e.g., results.csv)"
if (-not $OutputFilename.EndsWith(".csv")) {
    $OutputFilename += ".csv"
    Write-Host "Appended .csv. Filename is now: $OutputFilename" -ForegroundColor Yellow
}

$OutputFile = Join-Path -Path $OutputDirectory -ChildPath $OutputFilename
Write-Host "Results will be saved to: $OutputFile" -ForegroundColor Green

# ===================================================================
# 2. BENCHMARK PARAMETERS
# ===================================================================

$BlockRounds = 1000
Write-Host "------------------------------------------------------------------" -ForegroundColor Yellow
Write-Host "WARNING: Script is configured to run $BlockRounds rounds for EVERY file." -ForegroundColor Yellow
Write-Host "This will be VERY SLOW for large files (1mb.bin, 8mb.bin)." -ForegroundColor Yellow
Write-Host "To adjust, edit the `$BlockRounds` variable in the script." -ForegroundColor Yellow
Write-Host "------------------------------------------------------------------"
Start-Sleep -Seconds 3

$TestKeyHex = "00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF"

$WarmupRounds = 10

$EncFile = ".\temp.enc"
$DecFile = ".\temp.dec"

# ===================================================================
# 3. ENVIRONMENT PREPARATION
# ===================================================================
Write-Host "Starting benchmark..."
Write-Host "Setting power plan to High Performance (Administrator required)..." -ForegroundColor Yellow
try {
    powercfg /S SCHEME_MIN
} catch {
    Write-Host "WARNING: Failed to set power plan. Run as Administrator for best performance." -ForegroundColor Red
}

"Operation,Mode,Payload,PayloadSize_bytes,Run,BlockTime_ms,RoundsPerBlock" | Out-File -FilePath $OutputFile -Encoding utf8

# ===================================================================
# 4. MAIN BENCHMARK LOOP
# ===================================================================
foreach ($Mode in $ModesToTest) {
    foreach ($Payload in $PayloadsToTest) { 
        $PayloadPath = ".\$Payload"
        $PayloadSizeBytes = (Get-Item $PayloadPath).Length
        
        Write-Host "--- Testing: $Mode / $Payload (Rounds=$BlockRounds, N=$N_Runs) ---"

        & $ToolPath enc --in $PayloadPath --out $EncFile --key-hex $TestKeyHex --mode $Mode --allow-ecb --encode raw | Out-Null

        # Encryption benchmark
        Write-Host "  Benchmarking ENCRYPTION..."
        for ($w = 0; $w -lt $WarmupRounds; $w++) {
            & $ToolPath enc --in $PayloadPath --out $EncFile --key-hex $TestKeyHex --mode $Mode --allow-ecb --encode raw | Out-Null
        }

        for ($i = 1; $i -le $N_Runs; $i++) {
            $Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
            for ($j = 0; $j -lt $BlockRounds; $j++) {
                & $ToolPath enc --in $PayloadPath --out $EncFile --key-hex $TestKeyHex --mode $Mode --allow-ecb --encode raw | Out-Null
            }
            $Stopwatch.Stop()
            $BlockTimeMs = $Stopwatch.Elapsed.TotalMilliseconds
            $BlockTimeMsFormatted = "{0:N2}" -f $BlockTimeMs
            Write-Host "    Run $i/$N_Runs (enc): $BlockTimeMsFormatted ms"

            "enc,$Mode,$Payload,$PayloadSizeBytes,$i,$BlockTimeMs,$BlockRounds" | Out-File -FilePath $OutputFile -Encoding utf8 -Append
        }

        # Decryption benchmark
        Write-Host "  Benchmarking DECRYPTION..."
        for ($w = 0; $w -lt $WarmupRounds; $w++) {
            & $ToolPath dec --in $EncFile --out $DecFile --key-hex $TestKeyHex --mode $Mode --allow-ecb --encode raw | Out-Null
        }

        for ($i = 1; $i -le $N_Runs; $i++) {
            $Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
            for ($j = 0; $j -lt $BlockRounds; $j++) {
                & $ToolPath dec --in $EncFile --out $DecFile --key-hex $TestKeyHex --mode $Mode --allow-ecb --encode raw | Out-Null
            }
            $Stopwatch.Stop()
            $BlockTimeMs = $Stopwatch.Elapsed.TotalMilliseconds
            $BlockTimeMsFormatted = "{0:N2}" -f $BlockTimeMs
            Write-Host "    Run $i/$N_Runs (dec): $BlockTimeMsFormatted ms"

            "dec,$Mode,$Payload,$PayloadSizeBytes,$i,$BlockTimeMs,$BlockRounds" | Out-File -FilePath $OutputFile -Encoding utf8 -Append
        }
    }
}

# ===================================================================
# 5. CLEANUP
# ===================================================================
Write-Host "Benchmark complete. Results saved to $OutputFile"
Write-Host "Restoring Balanced power plan..."
powercfg /S SCHEME_BALANCED
Remove-Item $EncFile
Remove-Item $DecFile
Write-Host "Cleanup complete."