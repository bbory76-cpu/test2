# 영상작업실

한글 서비스. src/assets.json은 화면과 클라이언트 코드, src/server.mjs는 결제 서버입니다.

빌드: npm run build (node scripts/build-app.mjs)
검증: npm run validate (node scripts/validate-artifact.mjs)
Cloudflare 배포: npx wrangler deploy

토스는 test_ck_/test_sk_ 키만 허용하며 페이팔 API 주소는 sandbox로 고정되어 있습니다. 결제 완료는 서버 confirm/capture API로 검증하고, 가격과 통화를 확인합니다. 서명된 주문 쿠키와 제공업체 멱등성 키로 재처리를 방지하며, 승인 완료 후 주문 쿠키는 즉시 폐기합니다. 이용권은 서명된 HttpOnly 쿠키로 현재 브라우저에 보관됩니다.
