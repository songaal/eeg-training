# Muse 뉴로피드백 트레이닝
Muse(MU-02) EEG 헤드셋용 실시간 뇌파 + 뉴로피드백 훈련 웹앱. 단일 HTML(`public/index.html`), 서버 없음.
- Web Bluetooth 필요: Android/데스크톱 Chrome (https). iPhone은 Bluefy 브라우저. 데모 모드는 어디서나 동작.
## Deploy
Cloudflare Workers Builds를 이 저장소에 연결하면 `main` push마다 자동 배포. 정적 파일만 있어 빌드 명령 불필요.

## 뇌기능 검사 (리포트)
"뇌기능 검사" 탭: 피검자 정보 입력 → 폐안·개안 각 60초(설정 가능) 측정 → 3쪽짜리 결과리포트(스펙트럼·브레인맵·항목별 막대·3D 스펙트럼·요약/정서·행동 게이지). "인쇄 / PDF 저장"으로 PDF 출력. 지표는 Muse 4채널 기반 근사 산출식(참고용)이며 최근 8건은 브라우저(localStorage)에 보관됩니다.
