import { readFile } from 'node:fs/promises';
import { runInNewContext } from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';

const source = await readFile(new URL('../upgrade/stencil-lines-v3.js', import.meta.url), 'utf8');
const trace = runInNewContext(source + '\ntraceCleanLines;');
const width = 192, height = 192;
function image(pixel) {
  const data = new Uint8ClampedArray(width * height * 4);
  for (let y = 0; y < height; y++) for (let x = 0; x < width; x++) data.set(pixel(x, y), (y * width + x) * 4);
  return data;
}
const total = lines => lines.reduce((sum, value) => sum + value, 0);

test('검은 면은 채우지 않고 테두리만 남긴다', () => {
  const data = image((x,y) => x >= 40 && x < 152 && y >= 40 && y < 152 ? [0,0,0,255] : [255,255,255,255]);
  const lines = trace(data, width, height);
  assert.ok(total(lines) > 350 && total(lines) < 700);
  for (let y = 50; y < 142; y++) for (let x = 50; x < 142; x++) assert.equal(lines[y * width + x], 0);
});

test('부드러운 명암과 균일한 검은 사진에는 선을 채우지 않는다', () => {
  const gradient = image((x) => [x, x, x, 255]);
  const black = image(() => [0,0,0,255]);
  assert.equal(total(trace(gradient, width, height)), 0);
  assert.equal(total(trace(black, width, height)), 0);
});

test('투명 PNG의 숨은 RGB는 가짜 윤곽선을 만들지 않는다', () => {
  const transparent = image((x,y) => [x, y, (x*y)%255, 0]);
  assert.equal(total(trace(transparent, width, height)), 0);
});

test('미세한 저대비 잡음은 제거하고 주요 경계는 보존한다', () => {
  const data = image((x,y) => {
    const v = x < 96 ? 70 + (x*17+y*31)%7 : 220 + (x*17+y*31)%7;
    return [v,v,v,255];
  });
  const lines = trace(data, width, height);
  assert.ok(total(lines) > 150 && total(lines) < 400);
  for (let y=0;y<height;y++) for(let x=0;x<width;x++) if(Math.abs(x-96)>3) assert.equal(lines[y*width+x],0);
});

test('민감도를 높이면 약한 경계를 더 보존한다', () => {
  const data = image(x => {const v=x<96?180:198;return [v,v,v,255]});
  assert.equal(total(trace(data, width, height, 8)), 0);
  assert.ok(total(trace(data, width, height, 100)) > 150);
});
