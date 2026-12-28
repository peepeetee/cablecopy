# cablecopy: downloads what the share page showed, file by file. Run again, it
# skips the files it has finished.
& {
  $ErrorActionPreference = 'Stop'
  $dir = $PWD.ProviderPath
  if ({{ASK}}) {
    Add-Type -AssemblyName System.Windows.Forms
    $b = New-Object System.Windows.Forms.FolderBrowserDialog
    $b.Description = if ((Get-UICulture).Name -like 'zh*') { '選擇儲存位置' } else { 'Choose where to save' }
    $top = New-Object System.Windows.Forms.Form -Property @{ TopMost = $true }
    if ($b.ShowDialog($top) -ne 'OK') { 'No folder chosen, nothing downloaded.'; return }
    $dir = $b.SelectedPath
  }
  try {
    $w = New-Object Net.WebClient
    $w.Proxy = $null
    $w.Encoding = [Text.Encoding]::UTF8
    $files = @(($w.DownloadString('{{LIST}}') | ConvertFrom-Json).files)
    $total = [long]0
    foreach ($f in $files) { $total += [long]$f.s }
    $unit, $div = if ($total -ge 1GB) { 'GiB', 1GB } else { 'MiB', 1MB }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $show = -not [Console]::IsOutputRedirected
    $st = [hashtable]::Synchronized(@{ done = [long]0; got = [long]0; n = 0; skipped = 0; path = ''; stop = $false })
    function Draw {
      $part = [long]0
      if ($st.path) { $i = [IO.FileInfo]$st.path; if ($i.Exists) { $part = $i.Length } }
      $at = [Math]::Min($st.done + $part, $total)
      $share = if ($total) { $at / $total } else { 1 }
      $rate = ($st.got + $part) / [Math]::Max($clock.Elapsed.TotalSeconds, 0.001)
      $s = '[{0}] {1,3}%  {2:N1} of {3:N1} {4}  {5:N2} Gb/s' -f ('#' * [int][Math]::Floor(24 * $share)).PadRight(24, '-'), [Math]::Floor(100 * $share), ($at / $div), ($total / $div), $unit, ($rate * 8 / 1e9)
      if ($rate -gt 0 -and $at -lt $total) {
        $left = ($total - $at) / $rate
        $s += if ($left -ge 3600) { '  {0} h {1} min left' -f [Math]::Floor($left / 3600), [Math]::Floor($left % 3600 / 60) } elseif ($left -ge 60) { '  {0} min left' -f [Math]::Ceiling($left / 60) } else { '  {0} s left' -f [Math]::Ceiling($left) }
      }
      $width = [Math]::Max([Console]::WindowWidth - 1, 20)
      [Console]::Write("`r" + $s.PadRight($width).Substring(0, $width))
    }
    # A second thread downloads, so that drawing costs it nothing.
    # (DownloadFileAsync reports each small piece, which made it much slower.)
    $ps = [PowerShell]::Create()
    [void]$ps.AddScript({
      param($files, $dir, $w, $st)
      $ErrorActionPreference = 'Stop'
      foreach ($f in $files) {
        if ($st.stop) { return }
        $p = [IO.Path]::Combine($dir, $f.n)
        if ($f.d) { [void][IO.Directory]::CreateDirectory($p); continue }
        $time = ([DateTime]'1970-01-01').AddSeconds($f.m)
        $i = [IO.FileInfo]$p
        if ($i.Exists -and $i.Length -eq $f.s -and [Math]::Abs(($i.LastWriteTimeUtc - $time).TotalSeconds) -lt 3) {
          $st.done += [long]$f.s; $st.skipped++; continue
        }
        $st.path = $p
        $w.DownloadFile('{{ORIGIN}}' + $f.u + '{{KEY}}', $p)
        $st.path = ''
        [IO.File]::SetLastWriteTimeUtc($p, $time)
        $st.done += [long]$f.s; $st.got += [long]$f.s; $st.n++
      }
    }).AddArgument($files).AddArgument($dir).AddArgument($w).AddArgument($st)
    try {
      $run = $ps.BeginInvoke()
      while (-not $run.AsyncWaitHandle.WaitOne(250)) { if ($show) { Draw } }
      [void]$ps.EndInvoke($run)
      if ($show) { Draw; [Console]::WriteLine() }
      "Downloaded $($st.n) files to $dir" + $(if ($st.skipped) { " ($($st.skipped) were already there)" })
    } finally {
      # Also after Ctrl-C.
      $st.stop = $true
      $w.CancelAsync()
    }
  } catch {
    # Not Write-Error or throw: they print this whole script.
    Write-Host "`nStopped: $($_.Exception.GetBaseException().Message)`nRun it again to continue." -ForegroundColor Red
  }
}
