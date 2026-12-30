
param(
    [Parameter(Mandatory = $true)]
    [string]$EvidencePath
)

$ErrorActionPreference = "Stop"

# Project paths
$ScriptDir = $PSScriptRoot
$AI_Dir = Split-Path $ScriptDir -Parent

$PromptPath = Join-Path $AI_Dir "prompts\prompt-forensique.md"
$QwenDir = Join-Path $AI_Dir "qwen"
$LlamaDir = Join-Path $AI_Dir "llama"

# Models
$Models = @(
    @{
        Name = "qwen2.5:3b"
        Folder = $QwenDir
        Report = "rapport-qwen.md"
    },
    @{
        Name = "llama3.2:3b"
        Folder = $LlamaDir
        Report = "rapport-llama.md"
    }
)

# Verify input files
if (!(Test-Path $EvidencePath)) {
    throw "Fichier de preuves introuvable : $EvidencePath"
}

if (!(Test-Path $PromptPath)) {
    throw "Prompt introuvable : $PromptPath"
}

# Read prompt and evidence without modifying originals
$Prompt = Get-Content -LiteralPath $PromptPath -Raw
$Evidence = Get-Content -LiteralPath $EvidencePath -Raw

if ([string]::IsNullOrWhiteSpace($Evidence)) {
    throw "Le fichier de preuves est vide."
}

# Calculate integrity hashes
$EvidenceHash = (Get-FileHash -LiteralPath $EvidencePath -Algorithm SHA256).Hash
$PromptHash = (Get-FileHash -LiteralPath $PromptPath -Algorithm SHA256).Hash

# Same exact input for both models
$CompletePrompt = @"
$Prompt

==================================================
DONNEES FORENSIQUES A ANALYSER
==================================================

$Evidence
"@

# Verify Ollama API
try {
    $null = Invoke-RestMethod `
        -Uri "http://localhost:11434/api/tags" `
        -Method Get
}
catch {
    throw "Ollama ne répond pas. Lance Ollama avant de continuer."
}

foreach ($Model in $Models) {

    Write-Host ""
    Write-Host "========================================"
    Write-Host "Investigation avec $($Model.Name)"
    Write-Host "========================================"

    New-Item -ItemType Directory -Force $Model.Folder | Out-Null

    $Body = @{
        model = $Model.Name
        prompt = $CompletePrompt
        stream = $false
        options = @{
            temperature = 0
            seed = 42
            num_ctx = 8192
        }
    } | ConvertTo-Json -Depth 10

    $StartTime = Get-Date

    try {
        $Utf8Body = [System.Text.Encoding]::UTF8.GetBytes($Body)

	$Result = Invoke-RestMethod `
   	 -Uri "http://localhost:11434/api/generate" `
   	 -Method Post `
    	-ContentType "application/json; charset=utf-8" `
    	-Body $Utf8Body `
    	-TimeoutSec 1800

        $EndTime = Get-Date
        $Duration = [math]::Round(($EndTime - $StartTime).TotalSeconds, 2)

        $ReportPath = Join-Path $Model.Folder $Model.Report

        $Header = @"
# Rapport d'investigation — $($Model.Name)

- Date : $($StartTime.ToString("yyyy-MM-dd HH:mm:ss"))
- Modèle : $($Model.Name)
- Durée : $Duration secondes
- SHA-256 des preuves : $EvidenceHash
- SHA-256 du prompt : $PromptHash
- Température : 0
- Seed : 42
- Contexte demandé : 8192 tokens

---

"@

        $Header + $Result.response |
            Set-Content -LiteralPath $ReportPath -Encoding UTF8

        $Metadata = [ordered]@{
            model = $Model.Name
            start_time = $StartTime.ToString("o")
            end_time = $EndTime.ToString("o")
            duration_seconds = $Duration
            evidence_file = (Resolve-Path $EvidencePath).Path
            evidence_sha256 = $EvidenceHash
            prompt_sha256 = $PromptHash
            temperature = 0
            seed = 42
            context_requested = 8192
            prompt_tokens = $Result.prompt_eval_count
            generated_tokens = $Result.eval_count
            generation_duration_ns = $Result.eval_duration
        }

        $Metadata |
            ConvertTo-Json -Depth 5 |
            Set-Content (Join-Path $Model.Folder "metadata.json") -Encoding UTF8

        Write-Host "Rapport sauvegarde : $ReportPath" -ForegroundColor Green
        Write-Host "Duree : $Duration secondes"
        Write-Host "Tokens generes : $($Result.eval_count)"
    }
    catch {
        Write-Host "ERREUR avec $($Model.Name): $_" -ForegroundColor Red
        throw
    }
}

Write-Host ""
Write-Host "Les deux investigations sont terminees." -ForegroundColor Green
