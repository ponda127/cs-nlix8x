# 청소 일정

청소 담당자용 일정 페이지. 구글 앱스 스크립트(`scripts/trigger.gs`)가 30분마다 GitHub Actions를 실행해 예약을 받아 갱신·배포한다. GitHub 자체 예약 실행(매시 47분)은 예비다.
내용이 그대로면 `data.enc`는 다시 쓰지 않고(커밋 안 함), 확인 시각만 `checked.json`(커밋 안 함, 배포만)에 남긴다.

- 데이터(`site/p/*/data.enc`, `guests.enc`)는 AES-GCM으로 암호화돼 있다. 키는 공유 주소의 `#` 뒤에만 있고 서버로 전송되지 않는다.
- 숙소 이름·ID·캘린더 주소·키는 저장소에 없고 비밀값 `CONFIG`에만 있다 (`scripts/update.mjs` 머리말에 형식).
- 실행 기록(로그)에는 숙소 순번만 남긴다.
