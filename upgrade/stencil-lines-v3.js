// 선 전용 보강판. 기존 변환기는 보존하고 빌드의 마지막에 이 구현을 적용합니다.
function traceCleanLines(rgba, width, height, sensitivity = 60, style = 'outline') {
  const count = width * height;
  const gray = new Float32Array(count), tmp = new Float32Array(count), smooth = new Float32Array(count);
  for (let i = 0; i < count; i++) {
    const a = rgba[i * 4 + 3] / 255;
    gray[i] = (rgba[i * 4] * .299 + rgba[i * 4 + 1] * .587 + rgba[i * 4 + 2] * .114) * a + 255 * (1 - a);
  }
  // 넓은 명암을 채우지 않고 사진의 미세한 질감을 먼저 부드럽게 만듭니다.
  const scale = Math.max(width, height) / 960;
  const sigma = Math.max(.7, (style === 'detail' ? 1.2 : style === 'simple' ? 3.4 : 2.2) * scale);
  const radius = Math.ceil(sigma * 3), kernel = new Float32Array(radius * 2 + 1);
  let sum = 0;
  for (let k = -radius; k <= radius; k++) { const v = Math.exp(-k * k / (2 * sigma * sigma)); kernel[k + radius] = v; sum += v; }
  for (let k = 0; k < kernel.length; k++) kernel[k] /= sum;
  for (let y = 0; y < height; y++) for (let x = 0; x < width; x++) {
    let v = 0;
    for (let k = -radius; k <= radius; k++) v += gray[y * width + Math.max(0, Math.min(width - 1, x + k))] * kernel[k + radius];
    tmp[y * width + x] = v;
  }
  for (let y = 0; y < height; y++) for (let x = 0; x < width; x++) {
    let v = 0;
    for (let k = -radius; k <= radius; k++) v += tmp[Math.max(0, Math.min(height - 1, y + k)) * width + x] * kernel[k + radius];
    smooth[y * width + x] = v;
  }
  const magnitude = new Float32Array(count), direction = new Uint8Array(count), thin = new Float32Array(count);
  for (let y = 1; y < height - 1; y++) for (let x = 1; x < width - 1; x++) {
    const i = y * width + x;
    const gx = -smooth[i-width-1]-2*smooth[i-1]-smooth[i+width-1]+smooth[i-width+1]+2*smooth[i+1]+smooth[i+width+1];
    const gy = -smooth[i-width-1]-2*smooth[i-width]-smooth[i-width+1]+smooth[i+width-1]+2*smooth[i+width]+smooth[i+width+1];
    magnitude[i] = Math.hypot(gx, gy) / 4;
    direction[i] = Math.round((Math.atan2(gy, gx) * 180 / Math.PI + 180) / 45) % 4;
  }
  // 경계의 가장 강한 한 줄만 남겨 넓은 검은 띠를 없앱니다.
  const offsets = [1, width + 1, width, width - 1];
  for (let y = 2; y < height - 2; y++) for (let x = 2; x < width - 2; x++) {
    const i = y * width + x, d = offsets[direction[i]], m = magnitude[i];
    if (m > magnitude[i - d] && m >= magnitude[i + d]) thin[i] = m;
  }
  const high = (8 + (100 - Math.max(8, Math.min(100, sensitivity))) * .18) * (style === 'detail' ? .75 : style === 'simple' ? 1.2 : 1);
  const low = high * .45, seen = new Uint8Array(count), lines = new Uint8Array(count), queue = new Int32Array(count);
  const minLength = Math.max(5, Math.round(Math.max(width, height) * (style === 'detail' ? .008 : style === 'simple' ? .035 : .02)));
  // 강한 경계와 이어진 선만 살리고 짧은 점·잡선을 제거합니다.
  for (let start = 0; start < count; start++) {
    if (seen[start] || thin[start] < low) continue;
    let head = 0, tail = 1, strong = false;
    queue[0] = start; seen[start] = 1;
    while (head < tail) {
      const i = queue[head++], x = i % width, y = Math.floor(i / width);
      if (thin[i] >= high) strong = true;
      for (let dy = -1; dy <= 1; dy++) for (let dx = -1; dx <= 1; dx++) {
        const nx = x + dx, ny = y + dy, j = ny * width + nx;
        if (nx < 0 || nx >= width || ny < 0 || ny >= height || seen[j] || thin[j] < low) continue;
        seen[j] = 1; queue[tail++] = j;
      }
    }
    if (strong && tail >= minLength) for (let j = 0; j < tail; j++) lines[queue[j]] = 1;
  }
  return lines;
}

if (typeof document !== 'undefined') {
  renderStencil = function renderCleanStencil() {
    const w = oc.width, h = oc.height;
    sc.width = w; sc.height = h; history = [];
    const style = stencilStyle === 'hatch' ? 'simple' : stencilStyle;
    const lines = traceCleanLines(ox.getImageData(0, 0, w, h).data, w, h, +$('#detail').value, style);
    const out = sx.createImageData(w, h), ink = [1, 3, 5].map(i => parseInt($('#inkColor').value.slice(i, i + 2), 16));
    const radius = +$('#thickness').value - 1, transparent = $('#transparent').checked, mirror = $('#mirror').checked;
    for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
      let on = lines[y * w + x];
      if (!on && radius) outer: for (let dy = -radius; dy <= radius; dy++) for (let dx = -radius; dx <= radius; dx++) {
        if (dx * dx + dy * dy > radius * radius) continue;
        if (x + dx >= 0 && x + dx < w && y + dy >= 0 && y + dy < h && lines[(y + dy) * w + x + dx]) { on = 1; break outer; }
      }
      const i = (y * w + (mirror ? w - 1 - x : x)) * 4;
      out.data[i] = on ? ink[0] : 255; out.data[i + 1] = on ? ink[1] : 255; out.data[i + 2] = on ? ink[2] : 255;
      out.data[i + 3] = on || !transparent ? 255 : 0;
    }
    sx.putImageData(out, 0, 0);
    $('#resolution').textContent = w + ' × ' + h + ' px';
    $('#renderState').textContent = '명암 없이 선만 · 변환 완료';
    $('#detailValue').value = $('#detail').value; $('#thicknessValue').value = $('#thickness').value;
  };
  const simpleButton = document.querySelector('[data-style="hatch"]');
  simpleButton.dataset.style = 'simple'; simpleButton.textContent = '단순한 선';
  document.querySelector('[data-style="outline"]').textContent = '깔끔한 선';
  const help = document.createElement('p'); help.className = 'small muted';
  help.textContent = '명암을 채우지 않고 선만 남깁니다. 잔선이 많으면 민감도를 낮추거나 단순한 선을 선택하세요.';
  $('#styles').after(help);
  document.querySelectorAll('.mini p').forEach(p => {
    if (p.textContent.includes('해칭')) p.textContent = '깔끔한 선, 세밀한 선, 단순한 선으로 그리기 쉬운 도안을 만드세요.';
  });
  $('#resetBtn').onclick = () => renderStencil();
  $('#inkColor').value = '#000000';
  renderStencil();
}
