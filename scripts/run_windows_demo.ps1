<#
.SYNOPSIS
    Runs the NetPulse offline NIDS demonstration and evaluation workflow on Windows 11.
.DESCRIPTION
    Verifies Python and NetPulse installation, generates deterministic sample PCAPs
    (when absent or when -RegeneratePcaps is passed), trains the benign baseline
    without overwriting custom configs, runs offline PCAP analysis, and produces
    evaluation CSV, JSON, and Matplotlib threshold plots.
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = "configs\netpulse.example.yaml",
    [string]$BaselinePath = "data\baselines\normal_baseline.json",
    [string]$ManifestPath = "data\sample_pcaps\manifest.json",
    [string]$OutputDir = "outputs\evaluation",
    [switch]$RegeneratePcaps
)

$ErrorActionPreference = "Stop"

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)][string]$Description,
        [Parameter(Mandatory = $true)][scriptblock]$Command
    )
    Write-Host "`n==> $Description" -ForegroundColor Cyan
    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "Step failed ($Description) with exit code $LASTEXITCODE"
    }
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot
try {
    # 1. Resolve Python interpreter (prefer local .venv)
    $VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
    if (Test-Path $VenvPython) {
        $PythonExe = $VenvPython
    } elseif (Get-Command python -ErrorAction SilentlyContinue) {
        $PythonExe = (Get-Command python).Source
    } else {
        throw "Python 3 was not found. Install Python 3.10+ and create .venv first."
    }
    Write-Host "Using Python: $PythonExe"
    & $PythonExe --version
    if ($LASTEXITCODE -ne 0) { throw "Failed to execute Python." }

    # 2. Verify NetPulse dependencies and package import
    if (-not (Test-Path $ConfigPath)) {
        throw "Configuration file not found: $ConfigPath"
    }
    Invoke-Checked "Verifying NetPulse environment" {
        & $PythonExe -c "import netpulse, scapy, numpy, pandas, matplotlib, yaml; print('NetPulse environment OK:', netpulse.__version__)"
    }

    # 3. Generate deterministic synthetic PCAPs without overwriting existing files unless requested
    if ($RegeneratePcaps -or -not (Test-Path $ManifestPath)) {
        Invoke-Checked "Generating deterministic synthetic PCAP dataset" {
            & $PythonExe "scripts\generate_sample_pcaps.py"
        }
    } else {
        Write-Host "`n==> Using existing sample PCAP manifest: $ManifestPath (pass -RegeneratePcaps to regenerate)" -ForegroundColor Yellow
    }

    $TrainPcap = "data\sample_pcaps\exp_00_train_benign.pcap"
    if (-not (Test-Path $TrainPcap)) {
        throw "Training PCAP not found: $TrainPcap"
    }

    # 4. Train benign baseline if absent or when regenerating
    if ($RegeneratePcaps -or -not (Test-Path $BaselinePath)) {
        Invoke-Checked "Training normal traffic baseline -> $BaselinePath" {
            & $PythonExe -m netpulse.cli train-baseline --pcap $TrainPcap --config $ConfigPath --out $BaselinePath
        }
    } else {
        Write-Host "`n==> Using existing baseline: $BaselinePath (pass -RegeneratePcaps to retrain)" -ForegroundColor Yellow
    }

    # 5. Analyze representative PCAP sessions
    $SampleCaptures = @(
        "data\sample_pcaps\exp_01_eval_benign.pcap",
        "data\sample_pcaps\exp_02_port_scan_syn.pcap",
        "data\sample_pcaps\exp_04_syn_flood_limited.pcap",
        "data\sample_pcaps\exp_05_arp_spoofing_indicator.pcap"
    )
    foreach ($PcapFile in $SampleCaptures) {
        if (-not (Test-Path $PcapFile)) {
            throw "Expected sample PCAP missing: $PcapFile"
        }
        Invoke-Checked "Analyzing $PcapFile" {
            & $PythonExe -m netpulse.cli analyze --pcap $PcapFile --baseline $BaselinePath --config $ConfigPath
        }
    }

    # 6. Run labeled evaluation and generate CSV, JSON, and Matplotlib plots
    Invoke-Checked "Running labeled offline evaluation and threshold sweep" {
        & $PythonExe -m netpulse.cli evaluate --manifest $ManifestPath --baseline $BaselinePath --config $ConfigPath --out-dir $OutputDir
    }

    Write-Host "`nNetPulse Windows offline demo completed successfully." -ForegroundColor Green
    Write-Host "Outputs:"
    Write-Host "  Baseline:         $(Resolve-Path $BaselinePath)"
    Write-Host "  Experiment CSV:   $(Resolve-Path (Join-Path $OutputDir 'experiment_results.csv'))"
    Write-Host "  Threshold CSV:    $(Resolve-Path (Join-Path $OutputDir 'threshold_sweep.csv'))"
    Write-Host "  Summary JSON:     $(Resolve-Path (Join-Path $OutputDir 'evaluation_summary.json'))"
    Write-Host "  Threshold Plot:   $(Resolve-Path (Join-Path $OutputDir 'threshold_metrics_combined.png'))"
}
finally {
    Pop-Location
}
