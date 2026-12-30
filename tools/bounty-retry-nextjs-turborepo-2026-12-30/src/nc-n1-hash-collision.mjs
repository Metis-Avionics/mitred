// NC-N1 unit demo: replicate getHash from next@16.5.3
// server/image-optimizer/extract-etag.ts — sequential hash.update, no length prefix/delimiter.
import { createHash } from 'crypto'
function getHash(items) {
  const hash = createHash('sha256')
  for (let item of items) {
    if (typeof item === 'number') hash.update(String(item))
    else hash.update(item)
  }
  return hash.digest('base64url')
}
const CACHE_VERSION = 4 // actual value in image-optimizer.ts:72 at v16.5.3
// Pair A: href ends ".../img", width 1280 -- byte stream "...img" + "1280"
// Pair B: href ends ".../img1", width 280 -- byte stream "...img1" + "280"  (identical stream)
const a = getHash([CACHE_VERSION, 'https://cdn.example/img', 1280, 75, 'image/webp'])
const b = getHash([CACHE_VERSION, 'https://cdn.example/img1', 280, 75, 'image/webp'])
console.log('A (href=.../img,  w=1280):', a)
console.log('B (href=.../img1, w=280 ):', b)
console.log('COLLISION:', a === b)
