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
    # Else the downloads below wait for a window that is gone.
    [Threading.SynchronizationContext]::SetSynchronizationContext($null)
  }
  $w = New-Object Net.WebClient
  $w.Proxy = $null
  $w.Encoding = [Text.Encoding]::UTF8
  $files = @(($w.DownloadString('{{LIST}}') | ConvertFrom-Json).files)
  $total = [long]0; $done = [long]0; $got = [long]0; $n = 0; $skipped = 0
  foreach ($f in $files) { $total += [long]$f.s }
  $unit, $div = if ($total -ge 1GB) { 'GiB', 1GB } else { 'MiB', 1MB }
  $clock = [Diagnostics.Stopwatch]::StartNew()
  $drawn = [Diagnostics.Stopwatch]::StartNew()
  $show = -not [Console]::IsOutputRedirected
  function Draw([long]$part) {
    if (-not $show) { return }
    $at = [Math]::Min($done + $part, $total)
    $share = if ($total) { $at / $total } else { 1 }
    $rate = ($got + $part) / [Math]::Max($clock.Elapsed.TotalSeconds, 0.001)
    $s = '[{0}] {1,3}%  {2:N1} of {3:N1} {4}  {5:N2} Gb/s' -f ('#' * [int][Math]::Floor(24 * $share)).PadRight(24, '-'), [Math]::Floor(100 * $share), ($at / $div), ($total / $div), $unit, ($rate * 8 / 1e9)
    if ($rate -gt 0) {
      $left = ($total - $at) / $rate
      $s += if ($left -ge 3600) { '  {0} h {1} min left' -f [Math]::Floor($left / 3600), [Math]::Floor($left % 3600 / 60) } elseif ($left -ge 60) { '  {0} min left' -f [Math]::Ceiling($left / 60) } else { '  {0} s left' -f [Math]::Ceiling($left) }
    }
    $width = [Math]::Max([Console]::WindowWidth - 1, 20)
    [Console]::Write("`r" + $s.PadRight($width).Substring(0, $width))
    $drawn.Restart()
  }
  try {
    foreach ($f in $files) {
      $p = [IO.Path]::Combine($dir, $f.n)
      if ($f.d) { [void][IO.Directory]::CreateDirectory($p); continue }
      $time = ([DateTime]'1970-01-01').AddSeconds($f.m)
      $i = [IO.FileInfo]$p
      if ($i.Exists -and $i.Length -eq $f.s -and [Math]::Abs(($i.LastWriteTimeUtc - $time).TotalSeconds) -lt 3) {
        $done += $f.s; $skipped++; continue
      }
      $t = $w.DownloadFileTaskAsync('{{ORIGIN}}' + $f.u + '{{KEY}}', $p)
      while (-not $t.Wait(250)) { Draw ([IO.FileInfo]$p).Length }
      [IO.File]::SetLastWriteTimeUtc($p, $time)
      $done += $f.s; $got += $f.s; $n++
      if ($drawn.ElapsedMilliseconds -ge 250) { Draw 0 }
    }
    Draw 0
    if ($show) { [Console]::WriteLine() }
    "Downloaded $n files to $dir" + $(if ($skipped) { " ($skipped were already there)" })
  } catch {
    if ($show) { [Console]::WriteLine() }
    Write-Error "Stopped: $($_.Exception.GetBaseException().Message). Run it again to continue." -ErrorAction Continue
  } finally {
    $w.CancelAsync(); $w.Dispose()
  }
}
