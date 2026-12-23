import fs from 'node:fs/promises';
import path from 'node:path';
import { catalogDir as root } from '../../../scripts/paths.mjs';

await fs.mkdir(root, { recursive: true });
const checkedOn = '2026-09-29';
const cutoff = '2026-07-01';
const raw = JSON.parse(await fs.readFile(path.join(root, 'verified.json'), 'utf8'));
const categories = [
  ['it', 'Общие IT-вакансии и агрегаторы'],
  ['frontend', 'JavaScript, TypeScript, frontend, React, Vue, Angular и Node.js'],
  ['backend', 'Backend, fullstack и смешанный стек разработки'],
  ['python', 'Python, Django и Flask'],
  ['java', 'Java и JVM'],
  ['go', 'Go и Rust'],
  ['dotnet', 'C#, .NET, F# и Microsoft Stack'],
  ['cpp', 'C, C++ и embedded'],
  ['php', 'PHP, Yii, Symfony и Laravel'],
  ['otherlangs', 'Ruby, Elixir, Scala и Haskell'],
  ['mobile', 'Мобильная разработка: iOS, Android, Swift, Kotlin, Flutter и Dart'],
  ['qa', 'QA, ручное тестирование и автоматизация'],
  ['devops', 'DevOps, SRE, системное администрирование и DevSecOps'],
  ['security', 'Информационная безопасность и pentest'],
  ['data', 'Data Science, AI, ML, Data Engineering, BI и базы данных'],
  ['analytics', 'Системная, бизнес- и продуктовая аналитика; визуализация данных'],
  ['gamedev', 'GameDev, Unity, Unreal Engine, игровые арт и анимация'],
  ['enterprise', '1С, SAP и Bitrix'],
  ['management', 'Product, Project, Agile, архитектура и руководители'],
  ['junior', 'Junior, стажировки, выпускники и вакансии без опыта'],
  ['companies', 'Карьерные каналы компаний'],
  ['remote', 'Удалённая работа и релокация'],
  ['regional', 'Международные и региональные вакансии'],
  ['web3', 'Blockchain, Web3 и crypto'],
  ['design', 'Дизайн, UX/UI и графика'],
  ['marketing', 'Digital, маркетинг, SMM, SEO, PR и реклама'],
  ['writing', 'Копирайтинг, редактура, переводы и медиа'],
  ['freelance', 'Фриланс, проектная работа и заказы'],
  ['other', 'Смежные и другие профессии: HR, финансы, право, образование, продажи'],
  ['career', 'Карьерные материалы, сообщества и каталоги'],
];
const categoryTitle = Object.fromEntries(categories);
const manual = new Map();
function assign(category, handles) {
  for (const handle of handles.split(/\s+/).filter(Boolean)) manual.set(handle.toLowerCase(), category);
}
assign('it', 'Getitrussia myjobit jc_it jobGeeks habr_career geekjobs it_vac jobs_it itjobsfeed refer_me_it vakansii_it progjob JobOfferInside devs_it jobfeeds thehire recrytingIT jobs_for_it it_vakansii_jobs it_vak Itjobonline jobsearchit hr_itwork');
assign('frontend', 'front_end_jobs javascript_jobs nodejs_jobs angular_jobs vuejs_jobs react_js_jobs forfrontend jsdevjob javascript_jobs_feed job_webdev runello_rus_frontend job_react frontend_vakansii nodejs_jobs_feed nodejsjobsfeed javascriptjobjs JScript_jobs senior_frontender tehranreact_jobs js_rabota');
assign('backend', 'fordev fullstack_job_geeklink runello_rus_backend java_c_net_golang_jobs runello_rus_webdevelopment backend_frontend_jobs back_rabota');
assign('python', 'django_jobs ru_pythonjobs python_vacancy pythonrabota forpython pydevjob job_python python_vakansii1 python_django_work python_jobs talentojobs pythonpythonjobs p_rabota RabotaPython remote_python_jobs');
assign('java', 'jvmjobs job_java job_javadevs javadevjob java_rabota');
assign('go', 'gogetajob jobgolang golangjob rabota_golang golang_jobs forgoandrust godevjob go_kz_vacancy rust_jobs_feed rust_jobs');
assign('dotnet', 'DotNetRuJobs csharpdevjob fsharp_jobs microsoftstackjobs');
assign('cpp', 'cppdevjob rabotaembedded');
assign('php', 'yii_jobs rabotaphp php_jobs php_symfony_laravel_job yiijobs PHPrabota remote_php_jobs');
assign('otherlangs', 'scala_jobs haskell_job rubyjob');
assign('mobile', 'mobiledevjob mobile_jobs swiftbook_job kotlin_jobs android_jobs react_native_jobs forallmobile dartlang_job dartlang_jobs rabota_flutter mobilejobskz mobjobskz mobile_jobs_feed');
assign('qa', 'qa_jobs qajuniors QA_relocate qaIndia qajobsoffers rabotadlaqa qajobs softwaretestingjobhelp YotolabQA jobforqa testerrjob jun_qa qa_rab RemotiveJobs_QA');
assign('devops', 'sysadmin_jobs sysadmin_rabota fordevops devops_jobs devops_jobs_feed DevOpsSRE_Jobs JobsforDevsandOps devsecopskz_jobs devops_rabota remotedevopsandsysadminjobs');
assign('security', 'RuSecJobs hackdevjob');
assign('data', 'datajobs datasciencejobs biheadhunter bds_job dev_connectablejobs datajobschannel ml_jobs_kz kz_bi_jobs datajob rabota_v_ii Machinelearning_Jobs not_boring_ds_jobs opento_data de_rabota datasciencejobseeker sql_jobs pgsqljobs ai_rabota remotedatajobsenglish aimrecruits remote_ai_jobs');
assign('analytics', 'analysts_hunter analyst_job foranalysts tzprofi_job saba_hunter analyst_geeklink dataviz_jobs analitiki_rabota');
assign('gamedev', 'ue_pub unityjobs_pub gamedevjob rabota_v_gamedeve gamedevjobtinder GameDev_and_Tech_vacancy devjobs Gamedevjobs gamedev_vakansii young_gamedev gdjobs forgamedev gamedev_unity_unreal_engine_jobs job_gamedev ingamejob_art');
assign('enterprise', 'sapjobrus joboneC bitrix_work r1job r1_Management_job');
assign('management', 'itarchitect_jobs forproducts hireproproduct products_jobs productvacancy agile_jobs projects_jobs pmin_jobs jobfortm projects_jobs_feed product_jobs hh_vacancy_product_project productjobgo product_project_hr_geeklink MVTOPvacancy juniors_managers_jobs careerstation_pm jobs_project_managers arh_rabota RemotiveJobs_Business');
assign('junior', 'mgimo_career juniors_rabota_jobs profenture yuniorapp studyqa myitjob young_intern newdirections jobs_juniors_remote junior_designers studentsuper jobbyrussia jobforjunior young_june remotejun juno_jobs junior_vacancies jobs_for_it_juniors futru_it trandycareer offervacancy it_interns bigtechjobs YCRJobs job_it_junior junior_dou_ua kpi_work internsgo higherspro internshiptojobs');
assign('companies', 'avito_career ya_jobs alfadigital_jobs careersber ozon_tech_vacancies');
assign('remote', 'Relocats Remoteit remote_it_jobs jobs_abroad devaller remotedevjobs it_vacancy_relocation youritjob choicy_work hiddengurus zarubezhom_jobs evacuatejobs young_relocate opento_relocate theyseeku_it sea_relocation remotejobss remote_jobs_relocate Relocated_job RabotaUdalenka naudalenkebro relocation_vacancies relocateme rabota_linkedin remote_w0rk opento_dev remotegeekjob NormRemote relocaty_jobs talentservicejobs RemotiveJobs_All_Others RemoteCareerHub jobs_us_uk samuznajchannel samuznaj');
assign('regional', 'workitkz devkz_jobs it_jobs_kz jobvisauk devitjobs UnitedKingdom_Jobs bestlondonjob rusukrjobs serbia_jobs cyithr jobsincyprus montenegro_it_jobs itmoscow vacancykz rabotavserbii israjobs hiring_relocatin_hr_it georgiaitjobs cvjobge germanitjobs jobsineu valoreivagas arava_uzb jobs_inarmenia corptocorpjobs techcareersindia jobsinternshipswale devitjobs_us devitjobs_nl devjobro findwork ITjobsKZ WebJobsKz itexpert_vacancies ujobit wwjobs lobbyxIT dna325_conferenza sgcareers sgtechcareers switzerlanddevjobs ITjobsSG uajobit vagastibr stemjobslatam vagas_dev FAANGJob lobbyx jobitt_ukraine');
assign('web3', 'ethereum_jobs_market eth_jobs cryptojobslist cryptoheadhunter job_web3 yourweb3jobs ethereum_hh bloconomica Blockchain_geeklink soliditydevjobs blockchainjob careers_crypto cryptovakansii opento_crypto workingincrypto');
assign('design', 'uiux_jobs design_vacancy designhunters fordesigner designwork_vacansii designer_work designer_jobs uiux_jb Designs_job uxui_jobs jobs_design designers_ux_ui_graph_jobs uiux_jobs_resumes design_jobs_uxui pravkiforyou jun_hi_vacancies designpub_job designer_ru RemotiveJobs_Design');
assign('marketing', 'marketing_jobs seohr normrabota TargetContext mediajobs_ru dnative_job perezvonyu SMM_Q targetologkontekstolog people360_marketing vacancysmm workasap vacanciesrus prwork forallmarketing digital_jobster digital_hr marketing_rabota over100 dnative_job100 RemotiveJobs_Marketing');
assign('writing', 'work_copywriters copywriter_vacancies Work4writers kopirayter_kopirayting Dorogoj_redaktor_Teksty textodromo copy_go self_ma Copy_Digital need_a_writer dddwork RemotiveJobs_Writing');
assign('freelance', 'webfrl getFreelance ru_freelancers cgfreelance freelance_vacancy FreelancerDesk itfreelancers itfreelance Normfreelance digitaltender cgAIFreelance');
assign('other', 'huggabletalents nanyatassistenta finexecutive legaljobsradar theyseeku rabotauvalery legaltalents kudavalera edujobs working_in_finance work_for_buyers vacanciesbest tutvacancy samuznaj hrhubvacancy hrdigital hr_recrute hr_recr horseatwork bankman_20 amurpoint dna325 sales_rabota call_rabota RemotiveJobs_CustomerService RemotiveJobs_Sales remotelegalfinancejobs remoteHRjobs findmyremote_recruitment work_in_accounting');
assign('career', 'newhr devs_kz HRArchitect HRTechRU careernoborders communityHR hrcampus jobster_guru whats_about_work freelancerinua findtechjobs remotejobsenglish best_itjob it_rab referralmaiya ozon_tech tprogers code2careerai');
assign('remote', 'brain_drain_ru kudavalera divanjobs djinni_relocate');
assign('regional', 'itrecruit_ua');
assign('it', 'digitaljob_ch get_job_or_die pogromisty itlenta itjobs_nocode freeIT_job');

const hints = {
  'Разные роли и языки': 'it', 'Frontend': 'frontend', 'Backend': 'backend', 'Python': 'python',
  'Java': 'java', 'Golang': 'go', 'Rust': 'go', 'C++ / C': 'cpp', 'PHP': 'php',
  'Mobile — iOS / Android': 'mobile', 'Flutter / Dart': 'mobile', 'Ruby': 'otherlangs',
  'Scala': 'otherlangs', 'Haskell': 'otherlangs', 'Data Science, ML и Deep Learning': 'data',
  'SQL и базы данных': 'data', 'Аналитика': 'analytics', 'QA — тестирование': 'qa',
  'DevOps и системные администраторы': 'devops', 'Информационная безопасность': 'security',
  'GameDev': 'gamedev', '1С': 'enterprise', 'SAP': 'enterprise', 'Bitrix': 'enterprise',
  'Product / Project Management': 'management', 'Архитектура и руководство': 'management',
  'UX/UI дизайн': 'design', 'Marketing, SMM, SEO': 'marketing', 'Блокчейн': 'web3',
  'Удалёнка и релокация': 'remote', 'Международные и региональные': 'regional',
  'Украина — IT и digital': 'regional', 'Junior и стажировки': 'junior',
  'Карьерные ресурсы': 'career', 'Нетехнические роли в IT': 'other',
  'Продажи и поддержка в IT': 'other', 'Смежные профессии': 'other', 'Тексты и редактура': 'writing',
};
const notes = {
  young_relocate: 'Дополнительный адрес того же источника, что @opento_relocate: в публичных лентах совпали тексты, номера и даты постов.',
  opento_relocate: 'Вакансии за пределами РФ и РБ. Также доступен через @young_relocate; в основной подборке учтён один раз.',
  nodejs_jobs_feed: 'Есть сообщение о переезде в @nodejsjobsfeed; старый адрес не обновляется.',
  ru_pythonjobs: 'В ленте прямо объявлено, что канал больше не принимает и не публикует вакансии.',
  gamedev_vakansii: 'Нынешнее название — «Переходник»; не считать самостоятельной актуальной лентой вакансий.',
  uiux_jb: 'Нынешнее название — «UI/UX Jobs | Переходник»; не считать самостоятельной актуальной лентой вакансий.',
  ujobit: 'Старый адрес из подборки JOBITT; сейчас пустое название ujobit. Актуальный JOBITT найден отдельно: @jobitt_ukraine.',
  pogromisty: 'Нынешнее название — Deleted Account. Содержание как действующий источник вакансий не подтверждено.',
  smm_q: 'Сейчас группа продаёт продвижение соцсетей; не соответствует исходному описанию вакансий.',
  itlenta: 'Название включает вакансии и P2P/арбитраж; смешанный и потенциально шумный чат.',
  newhr: 'Агентство, исследования и рекрутинг; не отдельная чистая лента вакансий.',
  devs_kz: 'Карьера в Казахстане и мире, мероприятия и отраслевые материалы; смешанный контент.',
  hrarchitect: 'HRTech, цифровая трансформация HR и отдельные вакансии; смешанный контент.',
  hrtechru: 'Новости и исследования HRTech; не отдельная лента вакансий.',
  hrcampus: 'Технологии и AI в HR; не отдельная лента вакансий.',
  communityhr: 'Авторский рекрутинговый канал; не считать подтверждённой отдельной лентой вакансий.',
  careernoborders: 'Советы о международной карьере, рынке, LinkedIn и релокации; авторский канал.',
  jobster_guru: 'Рабочие будни и мемы; вакансии вынесены в @digital_jobster.',
  whats_about_work: 'Инструменты и материалы для поиска работы в IT.',
  freelancerinua: 'Украина; советы о фрилансе и дистанционной работе, не только предложения работы.',
  findtechjobs: 'Текущая тема — карьера, бизнес-идеи и доход; старое название не доказывает специализацию на IT-вакансиях.',
  remotejobsenglish: 'Каталог англоязычных удалённых вакансий и тематических каналов Remotive; последние видимые посты не свежие.',
  best_itjob: 'Навигация по сети IT-каналов, а не самостоятельная ежедневная лента вакансий.',
  it_rab: 'Навигация по сети IT-каналов, а не самостоятельная ежедневная лента вакансий.',
  referralmaiya: 'Разборы и рекомендации к резюме; не лента вакансий. Добавлен как карьерный ресурс.',
  ozon_tech: 'Общий технологический канал Ozon; карьерные материалы среди технического контента.',
  tprogers: 'Общий чат программистов, не специализированный чат вакансий.',
  code2careerai: 'Индия; кодинг, подготовка к интервью, рекомендации и рефералы; общее сообщество.',
  dataviz_jobs: 'Дашборды, инфографика, data-art и визуализация данных; в том числе удалённая работа.',
  foranalysts: 'Digital-аналитика и Data Science.',
  jobvisauk: 'Международные вакансии с visa sponsorship; свежесть публично не установлена.',
  devitjobs: 'Великобритания; вакансии разработки и IT.',
  devitjobs_us: 'США; IT и разработка.',
  devitjobs_nl: 'Нидерланды; IT и разработка.',
  devjobro: 'Румыния; IT и разработка.',
  switzerlanddevjobs: 'Швейцария; вакансии разработчиков.',
  sgcareers: 'Сингапур; вакансии разных профессий.',
  sgtechcareers: 'Сингапур; технические вакансии и стажировки.',
  itjobssg: 'Сингапур; постоянные и контрактные IT-позиции; старые видимые публикации.',
  stemjobslatam: 'Латинская Америка; удалённые STEM-вакансии.',
  vagas_dev: 'Бразилия; вакансии разработки.',
  vagastibr: 'Бразилия; чат с IT-вакансиями.',
  valoreivagas: 'Бразилия; технические и корпоративные вакансии.',
  techcareersindia: 'Индия; технические вакансии.',
  jobsinternshipswale: 'Индия; вакансии, стажировки и off-campus hiring.',
  aimrecruits: 'Индия; Analytics, Data Science и AI.',
  itexpert_vacancies: 'Украина; нынешняя специализация включает IT, MilTech и DefTech.',
  dna325: 'Украина; нетехнические позиции в IT и deftech: маркетинг, продажи, PM, HR, финансы и право.',
  dna325_conferenza: 'Украина и международные предложения; вакансии вместе с конференциями и мероприятиями.',
  lobbyxit: 'Украина; IT-вакансии.',
  lobbyx: 'Украина; вакансии разных направлений, отдельный IT-канал — @lobbyxIT.',
  jobitt_ukraine: 'Украина; актуальный канал JOBITT с вакансиями и кандидатами.',
  junior_dou_ua: 'Украина; стажировки, интернатуры и бесплатные программы IT-компаний.',
  internsgo: 'Украина; старт карьеры и предложения для junior.',
  kpi_work: 'Украина; работа для студентов и выпускников, старые видимые публикации.',
  job_it_junior: 'Junior IT; вакансии и карьерные материалы.',
  p_rabota: 'Python: Junior и Middle.',
  rabotapython: 'Python: Senior и Lead.',
  jscript_jobs: 'JavaScript: вакансии и стажировки.',
  senior_frontender: 'Frontend: вакансии и стажировки, не только senior.',
  pythonpythonjobs: 'Python: вакансии и стажировки.',
  jun_qa: 'QA: вакансии и стажировки для начинающих.',
  juniors_managers_jobs: 'Junior Product и Project.',
  ingamejob_art: 'Игровой арт и анимация.',
  cgaifreelance: 'CG-заказы с применением AI.',
  itjobs_nocode: 'No Code / вайб-кодинг; в описании заявлены вакансии, название изменилось.',
  remote_ai_jobs: 'Англоязычные удалённые AI, ML и Data Science вакансии.',
  remote_python_jobs: 'Англоязычные удалённые Python-вакансии.',
  remote_php_jobs: 'Англоязычные удалённые PHP-вакансии.',
  remotegeekjob: 'IT и digital предложения; удалённая работа.',
  brain_drain_ru: 'Стажировки, волонтёрство и работа за рубежом.',
  kudavalera: 'Релокация и работа в некоммерческом секторе.',
  huggabletalents: 'Вакансии в креативной и tech-индустриях.',
  itrecruit_ua: 'Украина; чат с вакансиями и рекомендациями кандидатов.',
  faangjob: 'Вакансии крупных технологических компаний; принадлежность канала этим компаниям не подтверждена.',
  internshiptojobs: 'Англоязычные вакансии разработчиков и IT-стажировки; публичная дата не установлена.',
  samuznajchannel: 'Удалённая работа и предложения за пределами РФ; связанный чат — @samuznaj.',
  working_in_finance: 'Бухгалтерия, финансы и работа с 1С; основной чат — @work_in_accounting.',
  work_in_accounting: 'Чат: бухгалтерия, финансы и 1С.',
  amurpoint: 'Промышленность, нефтегаз, горнодобыча и R&D; также карьерные материалы.',
};
const excluded = new Set(['pogromisty', 'ujobit', 'smm_q']);
const redirects = new Set(['ru_pythonjobs', 'nodejs_jobs_feed', 'gamedev_vakansii', 'uiux_jb']);
const aliases = new Map([['young_relocate', 'opento_relocate']]);
const rows = raw.map(record => {
  const handle = record.handle;
  const key = handle.toLowerCase();
  const category = manual.get(key) || hints[record.category_hint] || 'it';
  let status;
  if (aliases.has(key)) status = 'alias';
  else if (!['channel', 'group'].includes(record.kind)) status = 'unconfirmed';
  else if (excluded.has(key)) status = 'changed_topic_or_unusable';
  else if (redirects.has(key) || record.closure_detected) status = 'closed_or_redirect';
  else if (category === 'career') status = 'career_resource';
  else if (record.kind === 'group') status = 'job_chat';
  else if (!record.latest_visible_post) status = 'freshness_unknown';
  else if (record.latest_visible_post < cutoff) status = 'older_visible_posts';
  else status = 'recent_visible_posts';
  let note = notes[key] || '';
  if (!note && /резюм|resumes|CVs\b/i.test(record.title + ' ' + record.description)) note = 'Вакансии и резюме / поиск специалистов.';
  if (/^RemotiveJobs_|^(remotedatajobsenglish|remotedevopsandsysadminjobs|remotelegalfinancejobs|remoteHRjobs)$/i.test(handle)) {
    note = 'Англоязычная сеть Remotive; последние видимые посты старые, актуальность вакансий не подтверждена.';
  }
  const discoverySources = (record.sources || []).map(source => {
    if (/^https:\/\/telegram-channel\.net\/(?:tech-jobs|aimrecruits)\/$/.test(source)) return 'https://t.me/' + handle;
    return source;
  });
  return {
    username: '@' + handle, handle, url: 'https://t.me/' + handle,
    title: record.title || handle, kind: record.kind, category, category_name: categoryTitle[category],
    status, latest_visible_post: record.latest_visible_post || null,
    latest_visible_post_url: record.latest_post_url || null,
    public_feed_url: record.kind === 'channel' ? 'https://t.me/s/' + handle : null,
    checked_on: checkedOn, note,
    aliases: key === 'opento_relocate' ? ['https://t.me/young_relocate'] : [],
    canonical_url: aliases.has(key) ? 'https://t.me/' + aliases.get(key) : null,
    primary_source: 'https://t.me/' + handle,
    discovery_sources: [...new Set(discoverySources)],
    verification_error: record.error || record.feed_error || null,
  };
});
const acceptedStatuses = new Set(['recent_visible_posts', 'older_visible_posts', 'freshness_unknown']);
const channels = rows.filter(row => row.kind === 'channel' && acceptedStatuses.has(row.status));
const recent = channels.filter(row => row.status === 'recent_visible_posts');
const older = channels.filter(row => row.status === 'older_visible_posts');
const unknown = channels.filter(row => row.status === 'freshness_unknown');
const chats = rows.filter(row => row.status === 'job_chat');
const resources = rows.filter(row => row.status === 'career_resource');
const closed = rows.filter(row => row.status === 'closed_or_redirect');
const unconfirmed = rows.filter(row => row.status === 'unconfirmed');
const changed = rows.filter(row => row.status === 'changed_topic_or_unusable');
const duplicateAddresses = rows.filter(row => row.status === 'alias');
const statusCounts = {};
for (const row of rows) statusCounts[row.status] = (statusCounts[row.status] || 0) + 1;
const categoryCounts = categories.filter(([id]) => id !== 'career').map(([id, title]) => ({
  id, title, channels: channels.filter(row => row.category === id).length,
  recent_channels: recent.filter(row => row.category === id).length,
  chats: chats.filter(row => row.category === id).length,
})).filter(row => row.channels || row.chats);
const summary = {
  checked_on: checkedOn, recent_window_start: cutoff,
  candidate_addresses: rows.length,
  job_channels: channels.length,
  job_channels_with_recent_visible_posts: recent.length,
  job_channels_with_older_visible_posts: older.length,
  job_channels_without_visible_post_date: unknown.length,
  job_chats: chats.length,
  career_resource_channels: resources.filter(row => row.kind === 'channel').length,
  general_communities: resources.filter(row => row.kind === 'group').length,
  closed_or_redirect_channels: closed.length,
  duplicate_addresses: duplicateAddresses.length,
  changed_topic_or_unusable: changed.length,
  unconfirmed_addresses: unconfirmed.length,
  category_counts: categoryCounts,
  status_counts: statusCounts,
  invite_only_previews: 1,
};
const escape = value => String(value || '').replace(/\|/g, '\\|').replace(/[\r\n]+/g, ' ');
const formatDate = row => row.latest_visible_post ? '[' + row.latest_visible_post + '](' + row.public_feed_url + ')' : 'Не установлена';
const formatAddress = row => '[' + row.username + '](' + row.url + ')';
const out = [];
function add(text = '') { out.push(text); }
function table(items, withCategory = false, withDate = true) {
  add('| Адрес | Название' + (withCategory ? ' / направление' : '') + (withDate ? ' | Последний видимый пост' : '') + ' | Примечание |');
  add('|---|---|' + (withDate ? '---|' : '') + '---|');
  for (const row of items) {
    const title = escape(row.title) + (withCategory ? ' — ' + escape(row.category_name) : '');
    add('| ' + formatAddress(row) + ' | ' + title + (withDate ? ' | ' + formatDate(row) : '') + ' | ' + escape(row.note || '—') + ' |');
  }
  add();
}
function ordered(items) {
  return [...items].sort((a, b) => (b.latest_visible_post || '').localeCompare(a.latest_visible_post || '') || a.handle.toLowerCase().localeCompare(b.handle.toLowerCase()));
}
add('# Telegram: большой каталог каналов и чатов для поиска работы');
add();
add('Проверено: **29 сентября 2026 года**. Основной фокус — IT и разработка; дополнительно включены digital, дизайн, продукт, маркетинг, фриланс, стажировки и другие профессии.');
add();
add('Собрано **' + channels.length + ' каналов с вакансиями/заказами** и **' + chats.length + ' специализированных чатов**. Из каналов: ' + recent.length + ' с видимыми публикациями с 01.07.2026, ' + older.length + ' с более старыми публикациями, ' + unknown.length + ' без доступной публичной даты. Дополнительно: ' + resources.filter(row => row.kind === 'channel').length + ' карьерных каналов и каталогов, ' + resources.filter(row => row.kind === 'group').length + ' общих сообщества.');
add();
add('Это широкий найденный каталог, а не обещание перечислить все каналы Telegram: закрытые, неиндексируемые и недавно созданные источники веб-поиск может не показать. В каналы не вступал, сообщения не отправлял, содержимое и вложения не скачивал.');
add();
add('## Как читать список');
add();
add('- **Недавние публикации**: в публичном веб-превью найден хотя бы один пост не старше 90 дней на дату проверки. Это может быть вакансия, резюме, реклама или служебное сообщение, а не гарантия ежедневных актуальных вакансий.');
add('- **Старые публикации**: последний видимый пост раньше 01.07.2026. Это не доказательство окончательного закрытия канала; ссылки сохранены для полноты.');
add('- **Дата не установлена**: Telegram показывает канал и подписчиков, но публичная лента не дала дат. Это не то же самое, что несуществующий канал.');
add('- **Чаты** отделены от каналов. По их публичным карточкам нельзя надёжно определить дату последних сообщений.');
add('- **Не подтверждено**: веб-превью не позволило установить тип или существование публичного канала. Такие адреса не включены в число каналов с вакансиями.');
add('- **Вакансии не проверены на добросовестность**: проверялись источник, тематика и публичные даты, не работодатели и условия каждого объявления.');
add();
const filePrefix = '';
add('Файлы рядом с каталогом: [все принятые каналы](' + filePrefix + 'channels.txt), [каналы с недавними постами](' + filePrefix + 'channels_recent.txt), [IT-направления с недавними постами](' + filePrefix + 'channels_it_recent.txt), [чаты](' + filePrefix + 'job_chats.txt), [JSON с метаданными и источниками](' + filePrefix + 'telegram_job_channels.json).');
add();
add('## Сводка по направлениям');
add();
add('| Направление | Каналов, включая старые | С недавними постами | Чатов |');
add('|---|---:|---:|---:|');
for (const count of categoryCounts) add('| ' + count.title + ' | ' + count.channels + ' | ' + count.recent_channels + ' | ' + count.chats + ' |');
add();
add('## 1. Каналы с недавними видимыми публикациями');
add();
add('Сначала — технические направления, затем junior, работодатели, удалёнка, география и смежные профессии. Дата рядом со ссылкой — дата последнего видимого поста, а не последней гарантированно открытой вакансии.');
add();
for (const [id, title] of categories) {
  const items = recent.filter(row => row.category === id);
  if (!items.length) continue;
  add('### ' + title + ' — ' + items.length);
  add();
  table(ordered(items));
}
add('## 2. Каналы со старыми видимыми публикациями');
add();
add('Эти адреса оставлены для максимально широкого охвата. Начинать поиск работы лучше с раздела 1. Текущие объявления в этих каналах могут быть уже закрыты.');
add();
table(ordered(older), true);
add('## 3. Каналы, свежесть которых публично установить не удалось');
add();
add('Тип «канал» подтверждён по публичной карточке Telegram; доступных дат сообщений нет.');
add();
table(ordered(unknown), true);
add('## 4. Чаты и группы с вакансиями');
add();
add('Это группы с участниками, а не каналы с подписчиками. Возможны резюме, обсуждения, реклама и ограничения на публикацию; дата активности публично не проверена.');
add();
for (const [id, title] of categories) {
  const items = chats.filter(row => row.category === id);
  if (!items.length) continue;
  add('### ' + title + ' — ' + items.length);
  add();
  table(ordered(items), false, false);
}
add('## 5. Карьерные материалы, каталоги и общие сообщества');
add();
add('Полезное дополнение к поиску работы, но не включено в число специализированных каналов с вакансиями. В частности, @referralmaiya — про резюме.');
add();
table(ordered(resources.filter(row => row.kind === 'channel')), false, true);
table(ordered(resources.filter(row => row.kind === 'group')), false, false);
add('## 6. Переезды, закрытие и дополнительные адреса');
add();
table(ordered(closed), true);
table(duplicateAddresses, false);
add('Ссылки @young_relocate и @opento_relocate объединены как один источник: при проверке совпали тексты, номера и даты 16 последних видимых постов. Это вывод по публичным лентам, не проверка внутреннего Telegram ID.');
add();
add('## 7. Адреса с изменившейся темой или непригодным текущим содержимым');
add();
table(ordered(changed), true, false);
add('## 8. Не подтверждённые публичным веб-превью адреса');
add();
add('Не считать их действующими каналами. Ответ Telegram «Contact» или отсутствие веб-превью не доказывают удаление: для уточнения может понадобиться авторизованный Telegram.');
add();
table(unconfirmed, true, false);
// Keep invitation tokens in the private dataset, not in this script.
const invitations = JSON.parse(await fs.readFile(path.join(root, 'invite_only.json'), 'utf8').catch(error => {
  if (error.code !== 'ENOENT') throw error;
  return '[]';
}));
if (invitations.length) {
  add('## 9. Дополнительные источники по приглашению');
  add();
  for (const item of invitations) add('- [' + item.title + '](' + item.url + ')');
  add();
}
add('## Источники и метод проверки');
add();
add('Адреса искались через веб-поиск, профильные подборки, открытые списки сообществ и ссылки самих каналов. После обнаружения проверялись публичная карточка https://t.me/USERNAME и, для каналов, лента https://t.me/s/USERNAME. Тип определялся по «subscribers» / «members», а даты — по времени постов. Тематические категории — редакционная классификация по названию, описанию и контексту обнаружения.');
add();
add('Главные каталоги и публикации, использованные для обнаружения:');
add();
const sources = [
  ['ChoiceIT: IT-каналы и чаты по специализациям', 'https://choiceit.me/ru/tg-kanaly-dlya-poiska-razrabotchikov'],
  ['FirstMessage: каналы с вакансиями', 'https://firstmessage.ru/telegram-kanaly-s-vakansiyami/'],
  ['NewHR: открытый список Telegram-сообществ', 'https://github.com/NewHR/telegram'],
  ['Ebazhanov: IT vacancies', 'https://github.com/Ebazhanov/it-vacancies'],
  ['DigitalBroccoli: IT-вакансии', 'https://digitalbroccoli.com/ru/30-telegram-channels-it/'],
  ['UNjobs: каналы с вакансиями', 'https://unjobs.ru/novosti/telegram-kanaly-s-vakansiyami-kotorye-my-chitaem'],
  ['Сообщества Казахстана', 'https://saubakirov.github.io/KZ-IT-telegram-list/ru/'],
  ['Huntflow: IT-каналы и чаты', 'https://huntflow.media/it-vacancies-chats-and-channels/'],
  ['Potok: IT и digital', 'https://potok.io/blog/hr-howto/telegram-channels-and-chats-with-vacancies-it-digital/'],
  ['Мел: вакансии и стажировки', 'https://mel.fm/ucheba/vuz/817523-25-telegram-kanalov-s-vakansiyami-i-stazhirovkami'],
  ['Т—Ж: IT-каналы для поиска работы', 'https://t-j.ru/short/tg-it-jobs/'],
  ['IDagent: международные источники вакансий', 'https://www.idagent.pro/job-sources'],
  ['Habr: работа за рубежом', 'https://habr.com/ru/articles/919520/'],
  ['Habr: открытая таблица IT-каналов', 'https://habr.com/ru/posts/877182/'],
  ['Открытая таблица Telegram-каналов', 'https://docs.google.com/spreadsheets/d/1N1TUsIIdEOH6MPdIyeWJk3cF7snPLOL11aNstcLGiNU/edit'],
  ['Young & Junior: сеть каналов', 'https://youngjunior.ru/employers/telegram'],
  ['Neironka: сеть IT-вакансий', 'https://neironka.ru/'],
  ['Neironka: каналы по стеку и ролям', 'https://neironka.com/'],
  ['DOU: источники вакансий в Украине', 'https://dou.ua/forums/topic/38574/'],
  ['Remotive: каталог тематических каналов', 'https://t.me/s/remotejobsenglish'],
  ['Asynchr: источники remote-вакансий разработчиков', 'https://asynchr.com/blog/tpost/79kggiovc1-where-to-post-remote-jobs-for-developers'],
];
for (const [name, url] of sources) add('- [' + name + '](' + url + ')');
add();
add('Для каждой записи отдельные ссылки обнаружения и первичная карточка сохранены в JSON. Сырые результаты проверки — в verified.json; время внутри ленты могло быть показано в UTC. Число подписчиков не использовалось как оценка качества.');
add();
add('Нет оплаты за отклики, проверки личности или перехода к сторонним рекрутерам в рамках этого исследования. Перед откликом проверяйте компанию и контакты самостоятельно; не перечисляйте деньги за «доступ к вакансии».');

const itCategories = new Set(['it','frontend','backend','python','java','go','dotnet','cpp','php','otherlangs','mobile','qa','devops','security','data','analytics','gamedev','enterprise','management','companies','web3']);
const technicalJuniorHandles = new Set('juniors_rabota_jobs myitjob young_intern jobs_juniors_remote jobforjunior young_june remotejun juno_jobs junior_vacancies jobs_for_it_juniors futru_it it_interns YCRJobs job_it_junior junior_dou_ua internshiptojobs'.toLowerCase().split(' '));
const technicalRecent = recent.filter(row => itCategories.has(row.category) || technicalJuniorHandles.has(row.handle.toLowerCase()) || (['regional', 'remote'].includes(row.category) && /\bIT\b|\bDev|Software|разработ|айти|программист/i.test(row.title)));
const urls = items => [...items].sort((a,b) => a.handle.toLowerCase().localeCompare(b.handle.toLowerCase())).map(row => row.url).join('\n') + '\n';
const json = {
  metadata: {
    ...summary,
    methodology: 'Web search discovery; public Telegram landing-page and /s feed checks. Recent means visible post on or after ' + cutoff + ', not a guarantee of a current vacancy.',
    exhaustive: false, employers_and_vacancies_individually_audited: false,
    joined_channels_or_groups: false, messages_sent: false, channel_content_exported: false,
  },
  records: rows,
  invite_only: invitations,
};
await Promise.all([
  fs.writeFile(path.join(root, 'telegram_job_channels.md'), out.join('\n') + '\n'),
  fs.writeFile(path.join(root, 'telegram_job_channels.json'), JSON.stringify(json, null, 2) + '\n'),
  fs.writeFile(path.join(root, 'channels.txt'), urls(channels)),
  fs.writeFile(path.join(root, 'channels_recent.txt'), urls(recent)),
  fs.writeFile(path.join(root, 'channels_it_recent.txt'), urls(technicalRecent)),
  fs.writeFile(path.join(root, 'channels_older.txt'), urls(older)),
  fs.writeFile(path.join(root, 'job_chats.txt'), urls(chats)),
  fs.writeFile(path.join(root, 'career_resources.txt'), urls(resources)),
  fs.writeFile(path.join(root, 'summary.json'), JSON.stringify(summary, null, 2) + '\n'),
]);
console.log(JSON.stringify(summary, null, 2));
const unmapped = raw.filter(row => !manual.has(row.handle.toLowerCase()) && !hints[row.category_hint]);
console.log('Unmapped (manual review): ' + JSON.stringify(unmapped.map(row => ({handle:row.handle,title:row.title}))));
