# keycensus: list the Windows certificate stores and their private keys (read only) as JSON.
# Output is the from_file: input of the windows-certstore source. docs/COLLECTORS.md#windows-certstore
$ErrorActionPreference = 'Stop'
$stores = @('LocalMachine\My', 'LocalMachine\WebHosting', 'LocalMachine\Root', 'LocalMachine\CA', 'LocalMachine\AuthRoot', 'CurrentUser\My')
$rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]
$ecdsa = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]
$out = foreach ($s in $stores) {
  try { $items = @(Get-ChildItem -Path ('Cert:\' + $s)) }
  catch { [pscustomobject]@{ store = $s; error = $_.Exception.Message }; continue }
  foreach ($c in $items) {
    $prov = $null; $export = $null; $kerr = $null
    if ($c.HasPrivateKey) {
      try {
        $k = $rsa::GetRSAPrivateKey($c)
        if (-not $k) { $k = $ecdsa::GetECDsaPrivateKey($c) }
        if ($k -and $k.PSObject.Properties['Key']) {
          $prov = $k.Key.Provider.Provider; $export = [string]$k.Key.ExportPolicy }
        elseif ($k -and $k.PSObject.Properties['CspKeyContainerInfo']) {
          $prov = $k.CspKeyContainerInfo.ProviderName; $export = [string]$k.CspKeyContainerInfo.Exportable }
      } catch { $kerr = $_.Exception.Message }
    }
    [pscustomobject]@{ store = $s; der = [Convert]::ToBase64String($c.RawData); has_key = [bool]$c.HasPrivateKey;
      provider = $prov; export = $export; key_error = $kerr; friendly = $c.FriendlyName }
  }
}
ConvertTo-Json -InputObject @($out) -Compress -Depth 3
