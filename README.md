# Muse 뉴로피드백 트레이닝
Muse(MU-02) EEG 헤드셋용 실시간 뇌파 + 뉴로피드백 훈련 웹앱. 단일 HTML(`public/index.html`), 서버 없음.
- Web Bluetooth 필요: Android/데스크톱 Chrome (https). iPhone은 Bluefy 브라우저. 데모 모드는 어디서나 동작.
## Deploy
Cloudflare Workers Builds를 이 저장소에 연결하면 `main` push마다 자동 배포. 정적 파일만 있어 빌드 명령 불필요.
