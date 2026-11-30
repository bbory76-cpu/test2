# 야학 스튜디오 (선작업실 · 영상작업실)

Cloudflare Workers + Firebase Auth/Firestore + PayPal Sandbox 결제(토스페이먼츠 가입 준비 중 UI 포함) 기반 서비스입니다.

## 배포 주소 (Cloudflare Workers)

- 선작업실: https://yahak-seonwork.bbory76.workers.dev
- 영상작업실: https://yahak-videowork.bbory76.workers.dev

## 주요 기능

- **선작업실**: 사진 → 윤곽선/세밀한 선/해칭, 선 민감도/두께/색상, 투명 배경, 좌우 반전, 그리기/지우기/실행 취소, PNG 내려받기, 실제 cm 크기 인쇄, 작업함 저장/불러오기.
- **영상작업실**: 대본(TXT/SRT/VTT) 분석 → 제목 5종, 설명, 키워드/해시태그, 챕터, 게시글, 클립 구간 추천 + 로컬 영상 크롭/자막/오디오 포함 WEBM 내보내기 + 콘텐츠 캘린더(.ics).
- **계정 및 결제 (Firebase + PayPal Sandbox)**:
  - Firebase Authentication 이메일 회원가입/로그인 (HttpOnly 서명 세션 쿠키)
  - Firestore `orders`, `entitlements`, `webhook_events` 서버 전용 저장 (`firestore.rules` 클라이언트 접근 전면 차단)
  - PayPal Sandbox Orders v2 + 서버 Capture 검증 + `/api/webhooks/paypal` 서명 검증·중복 방지·환불 동기화
  - 토스페이먼츠는 가맹점 가입 준비 중 상태로 결제 페이지 UI 유지 (테스트 키 입력 시 활성화 가능)

## 로컬 실행 및 테스트

```bash
npm run build
npm run validate
npm test
npm run dev
```

## 시크릿 설정 (Cloudflare Workers)

키는 절대 코드나 채팅에 넣지 말고, `.env.example`을 참고해 Cloudflare Workers 시크릿으로 직접 등록하세요.

```powershell
# 선작업실 (영상작업실은 --config 영상작업실/wrangler.toml 로 동일 실행)
npx wrangler secret put SESSION_SECRET --config 선작업실/wrangler.toml
npx wrangler secret put FIREBASE_PROJECT_ID --config 선작업실/wrangler.toml
npx wrangler secret put FIREBASE_API_KEY --config 선작업실/wrangler.toml
npx wrangler secret put FIREBASE_CLIENT_EMAIL --config 선작업실/wrangler.toml
npx wrangler secret put FIREBASE_PRIVATE_KEY --config 선작업실/wrangler.toml
npx wrangler secret put PAYPAL_CLIENT_ID --config 선작업실/wrangler.toml
npx wrangler secret put PAYPAL_CLIENT_SECRET --config 선작업실/wrangler.toml
npx wrangler secret put PAYPAL_ENV --config 선작업실/wrangler.toml
npx wrangler secret put PAYPAL_WEBHOOK_ID --config 선작업실/wrangler.toml
```

- `PAYPAL_ENV` 값은 `sandbox`로 입력합니다.
- PayPal Sandbox Webhook URL:
  - 선작업실: `https://yahak-seonwork.bbory76.workers.dev/api/webhooks/paypal`
  - 영상작업실: `https://yahak-videowork.bbory76.workers.dev/api/webhooks/paypal`
  - 구독 이벤트: `PAYMENT.CAPTURE.COMPLETED`, `PAYMENT.CAPTURE.REFUNDED`, `PAYMENT.CAPTURE.REVERSED`

## 최신 연결 상태 (2026-11-30)

위의 Sandbox 준비 안내 이후 **Firebase 실제 인증·Firestore와 PayPal Live 결제를 연결 완료**했습니다. 현재 배포본은 Live 환경이며 실제 주문 생성까지 확인했습니다. 사이트와 관리자 주소, 검증 범위 및 배포 버전은 [실서비스 연결 완료 기록](upgrade/실서비스-연결완료.md)을 확인하세요. 실제 금액 청구를 위한 승인 테스트는 수행하지 않았습니다.
