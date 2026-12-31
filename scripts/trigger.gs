// 청소 일정 갱신 시계: 30분마다 GitHub에 "지금 갱신"(workflow_dispatch)을 요청한다.
// GitHub 자체 예약 실행은 몇 시간씩 늦어지거나 빠지는 일이 잦아서, 시간은 구글 쪽에서 맞춘다. 이 PC가 꺼져 있어도 돈다.
//
// 설치 (한 번만)
//   1. script.google.com → 새 프로젝트 → 이 파일 전체를 붙여 넣고 저장
//   2. 프로젝트 설정(톱니바퀴) → 스크립트 속성 → GITHUB_TOKEN = GitHub 토큰
//      (Fine-grained 토큰, 저장소 cs-nlix8x · cs-cjaum0 만, 권한 Actions: Read and write)
//   3. 위쪽 함수 목록에서 setup 을 골라 실행 → 권한 허용
// 요청이 실패하면 구글이 실행 실패 메일을 보낸다 (트리거 메뉴에서 알림을 "즉시"로 바꿀 수 있다).

const REPOS = ['ponda127/cs-nlix8x', 'ponda127/cs-cjaum0'];
const WORKFLOW = 'update.yml';

function kick() {
  const token = PropertiesService.getScriptProperties().getProperty('GITHUB_TOKEN');
  if (!token) throw new Error('스크립트 속성 GITHUB_TOKEN 이 없습니다.');
  const failed = [];
  REPOS.forEach(function (repo) {
    const res = UrlFetchApp.fetch('https://api.github.com/repos/' + repo + '/actions/workflows/' + WORKFLOW + '/dispatches', {
      method: 'post',
      contentType: 'application/json',
      headers: { Authorization: 'Bearer ' + token, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' },
      payload: JSON.stringify({ ref: 'main' }),
      muteHttpExceptions: true,
    });
    // 성공하면 204. 401은 토큰 만료·오타, 403·404는 토큰 권한(저장소·Actions 쓰기) 문제다.
    if (res.getResponseCode() !== 204) failed.push(repo + ' HTTP ' + res.getResponseCode() + ' ' + res.getContentText().slice(0, 200));
  });
  if (failed.length) throw new Error('갱신 요청 실패: ' + failed.join(' / '));
}

// 30분 트리거를 (다시) 만들고 바로 한 번 실행한다. 여러 번 실행해도 트리거는 하나만 남는다.
function setup() {
  ScriptApp.getProjectTriggers().forEach(function (t) {
    if (t.getHandlerFunction() === 'kick') ScriptApp.deleteTrigger(t);
  });
  ScriptApp.newTrigger('kick').timeBased().everyMinutes(30).create();
  kick();
}
