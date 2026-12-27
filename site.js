// Point the main button at the download for this computer. Phones keep the full list.
{
  const ua = navigator.userAgent;
  const phone = /Android|iPhone|iPad|Mobile/.test(ua) || (/Mac/.test(ua) && navigator.maxTouchPoints > 1);
  const os = phone ? '' : /Windows/.test(ua) ? 'win' : /Mac/.test(ua) ? 'mac' : /Linux/.test(ua) ? 'linux' : '';
  const link = os && document.querySelector(`[data-os="${os}"]`);
  if (link) {
    const b = document.getElementById('get');
    b.href = link.href;
    b.textContent = 'Download for ' + link.textContent;
  } else {
    document.getElementById('others').remove();
  }
}
