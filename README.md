# Muse 뉴로피드백 트레이닝
Muse(MU-02) EEG 헤드셋용 실시간 뇌파 + 뉴로피드백 훈련 웹앱. 단일 HTML(`public/index.html`) + 로그인·설정 저장용 Worker(`src/worker.js`).
- Web Bluetooth 필요: Android/데스크톱 Chrome (https). iPhone은 Bluefy 브라우저. 데모 모드는 어디서나 동작.
## Deploy
Cloudflare Workers Builds를 이 저장소에 연결하면 `main` push마다 자동 배포. 빌드 명령 불필요.

## 뇌기능 검사 (리포트)
"뇌기능 검사" 탭: 피검자 정보 입력 → 폐안·개안 각 60초(설정 가능) 측정 → 3쪽짜리 결과리포트(스펙트럼·브레인맵·항목별 막대·3D 스펙트럼·요약/정서·행동 게이지). "인쇄 / PDF 저장"으로 PDF 출력. 지표는 Muse 4채널 기반 근사 산출식(참고용)이며 최근 8건은 브라우저(localStorage)에 보관됩니다.

## 브레인헬스 · 튼튼뇌훈련
호흡 · 기본 · 뇌이완 3단계(크리스탈 유리잔) · 집중력(대포) · 사고력(칠교) · 뇌건강 2단계(십자가·말씀 TTS) · 자동차 경주(좌 저베타·우 SMR). 모든 훈련에 피드백 소리(2초 이상 간격). 훈련 중 ESC = 종료, 결과창은 바깥 클릭/ESC로 닫힘.
- 피드백 소리(띵)는 최소 2초 간격. 소리를 꺼도 같은 간격으로 시각 피드백(원 확대·유리잔 생성·대포 장전)이 발생합니다.
- 호흡: 들숨 N초 · 날숨 N초, 게이지도 같은 주기. 초는 훈련 화면 위쪽 −/+ 버튼으로 즉시 변경.
- 기본: 원은 작게 유지되다가 피드백 순간에만 잠깐 커집니다.
- 집중력(대포): 띵 이후 표적 기둥(10×5)을 클릭. 클릭 타이밍 + 집중 수준·안정도에 따라 명중/빗나감/짧게 떨어짐.
- 종료 버튼은 확인창 없이 바로 결과 화면으로 이동합니다.
설정 탭의 "브레인헬스 훈련"에서 시간·호흡·유리잔 단계 수·클릭 제한 시간 등을 바꿀 수 있습니다.

## 로그인 · 설정 클라우드 저장
**로그인해야 앱을 쓸 수 있습니다**(첫 화면이 로그인). 아래 Secret 을 등록하기 전에는 아무도 들어갈 수 없습니다. Google 계정 또는 인증 앱(Authy 등)의 6자리 코드로 로그인하면 설정·훈련모드·기준선이 Durable Object(SQLite DB)에 저장됩니다. 기준선은 로그인 상태에서는 DB에만 둡니다. (훈련 기록은 저장하지 않음)
Cloudflare 대시보드 → Workers & Pages → eeg-training → Settings → Variables and Secrets 에 **Secret** 으로 등록:
- `GOOGLE_CLIENT_ID` : Google Cloud 콘솔의 OAuth 클라이언트(웹) ID. 승인된 JavaScript 원본에 `https://brain.kappy.app`
- `ALLOWED_EMAIL` : 로그인을 허용할 Google 이메일
- `TOTP_SECRET` : `python3 -c "import secrets,base64;print(base64.b32encode(secrets.token_bytes(20)).decode())"` 로 만든 키. 같은 키를 Authy 에 직접 입력
