/**
 * Human texts of rule findings, fix guides and «В порядке» lines. Plain language:
 * no jargon in titles, no dashes, exclamation marks or emoji (Koda copy rules).
 */

export interface Template {
  title: string;
  risk: string;
  aiWillDo: string;
  manualSteps: string[];
  cwe: string;
  /** Key of FIX_GUIDES. */
  guide: keyof typeof FIX_GUIDES;
}

/** `{name}` placeholders are filled by `fill`. */
export const TEMPLATES: Record<string, Template> = {
  "supabase-service-key": {
    title: "Ключ с полным доступом к базе записан в коде",
    risk: "Это секретный ключ Supabase, он обходит все правила доступа. С ним можно прочитать, изменить или удалить любые данные.",
    aiWillDo: "Перенесёт ключ на сервер, а в браузере оставит только публичный.",
    manualSteps: ["Выпустить новый секретный ключ в панели Supabase и отключить старый"],
    cwe: "CWE-798",
    guide: "secret",
  },
  "stripe-secret": {
    title: "Секретный ключ Stripe записан в коде",
    risk: "С ним можно оформлять возвраты, смотреть платежи клиентов и менять настройки магазина.",
    aiWillDo: "Уберёт ключ из кода, сервер будет брать его из переменной окружения.",
    manualSteps: ["Выпустить новый ключ в панели Stripe и удалить старый"],
    cwe: "CWE-798",
    guide: "secret",
  },
  "stripe-test": {
    title: "Тестовый ключ Stripe записан в коде",
    risk: "Настоящие деньги им не списать, но тестовые платежи и настройки магазина открыты всем, у кого есть код.",
    aiWillDo: "Уберёт ключ из кода, сервер будет брать его из переменной окружения.",
    manualSteps: [],
    cwe: "CWE-798",
    guide: "secret",
  },
  "ai-api-key": {
    title: "Ключ от ИИ-сервиса записан в коде",
    risk: "Кто найдёт ключ, сможет пользоваться моделью, а платить будете вы.",
    aiWillDo: "Перенесёт обращения к модели на сервер и уберёт ключ из кода.",
    manualSteps: ["Удалить старый ключ в кабинете ИИ-сервиса и создать новый", "Поставить там же лимит расходов"],
    cwe: "CWE-798",
    guide: "secret",
  },
  "cloud-key": {
    title: "Ключ от облачного аккаунта записан в коде",
    risk: "С ним можно хозяйничать в вашем облаке: читать файлы из хранилищ и запускать серверы за ваш счёт.",
    aiWillDo: "Уберёт ключ из кода, сервер будет брать его из переменной окружения.",
    manualSteps: ["Отозвать ключ в консоли облака и выпустить новый"],
    cwe: "CWE-798",
    guide: "secret",
  },
  "private-key": {
    title: "В проекте лежит приватный ключ",
    risk: "С ним можно подписывать что угодно от вашего имени и расшифровывать защищённые соединения.",
    aiWillDo: "Уберёт файл из проекта и добавит его в .gitignore.",
    manualSteps: ["Выпустить новую пару ключей и заменить старую везде, где она использовалась"],
    cwe: "CWE-321",
    guide: "secret",
  },
  "vcs-token": {
    title: "Ключ доступа к GitHub или GitLab записан в коде",
    risk: "С ним можно читать и менять ваши репозитории.",
    aiWillDo: "Уберёт ключ из кода, сервер будет брать его из переменной окружения.",
    manualSteps: ["Отозвать токен доступа в настройках GitHub или GitLab"],
    cwe: "CWE-798",
    guide: "secret",
  },
  "bot-token": {
    title: "Ключ Telegram-бота записан в коде",
    risk: "С ним кто угодно сможет управлять вашим ботом и читать сообщения пользователей.",
    aiWillDo: "Уберёт ключ из кода, бот будет брать его из переменной окружения.",
    manualSteps: ["Выпустить новый токен у @BotFather командой /revoke"],
    cwe: "CWE-798",
    guide: "secret",
  },
  "db-url": {
    title: "Пароль от базы данных записан в коде",
    risk: "Зная адрес и пароль, можно подключиться к базе напрямую и забрать все данные.",
    aiWillDo: "Уберёт адрес базы с паролем из кода и вынесет в переменную окружения.",
    manualSteps: ["Сменить пароль пользователя базы данных"],
    cwe: "CWE-798",
    guide: "secret",
  },
  "generic-secret": {
    title: "Похоже, в коде записан пароль или ключ",
    risk: "Если это настоящий секрет, его увидит любой, у кого есть доступ к коду.",
    aiWillDo: "Посмотрит на значение и, если это секрет, вынесет его в переменную окружения.",
    manualSteps: [],
    cwe: "CWE-798",
    guide: "secret",
  },
  "public-env-secret": {
    title: "Секретный ключ виден посетителям сайта",
    risk: "Из-за приставки в имени переменная {name} попадает в код страницы, и её значение может посмотреть любой посетитель.",
    aiWillDo: "Переименует переменную и перенесёт код, которому она нужна, на сервер.",
    manualSteps: ["Выпустить новый ключ в панели сервиса: старый уже мог кто-то увидеть"],
    cwe: "CWE-200",
    guide: "secret",
  },
  "env-not-ignored": {
    title: "Файл с ключами попадёт в git",
    risk: "Файла {file} нет в .gitignore. Если опубликовать код, ключи из него увидят все.",
    aiWillDo: "Добавит .env в .gitignore и создаст пример файла без значений.",
    manualSteps: ["Если код уже публиковали, заменить все ключи из этого файла"],
    cwe: "CWE-538",
    guide: "env",
  },
  "supabase-rls-off": {
    title: "Любой может читать и менять таблицу {table}",
    risk: "У таблицы нет правил доступа, а сайт работает с ней прямо из браузера. Значит, так же может сделать кто угодно.",
    aiWillDo: "Включит правила доступа: каждый пользователь будет видеть только свои записи.",
    manualSteps: ["Применить новую миграцию к базе Supabase"],
    cwe: "CWE-284",
    guide: "rls",
  },
  "supabase-rls-off-server": {
    title: "Таблица {table} не защищена правилами доступа",
    risk: "Сайт пока не обращается к ней из браузера, но с публичным ключом из кода сайта это может сделать кто угодно.",
    aiWillDo: "Включит для таблицы правила доступа.",
    manualSteps: ["Применить новую миграцию к базе Supabase"],
    cwe: "CWE-284",
    guide: "rls",
  },
  "firebase-rules-open": {
    title: "База Firebase открыта для всех",
    risk: "Правила в {file} разрешают кому угодно читать и менять данные.",
    aiWillDo: "Перепишет правила так, чтобы каждый видел только свои документы.",
    manualSteps: ["Опубликовать новые правила в консоли Firebase"],
    cwe: "CWE-284",
    guide: "rls",
  },
  "cors-credentials-any": {
    title: "Чужие сайты могут действовать от имени пользователей",
    risk: "Сервер принимает запросы с любого сайта и выполняет их так, будто их отправил вошедший пользователь.",
    aiWillDo: "Разрешит запросы только с ваших адресов.",
    manualSteps: [],
    cwe: "CWE-942",
    guide: "cors",
  },
  "jwt-unverified": {
    title: "Вход можно подделать",
    risk: "Сервер не проверяет подлинность данных входа, поэтому их можно подделать и попасть в чужой аккаунт.",
    aiWillDo: "Включит проверку подписи при входе.",
    manualSteps: [],
    cwe: "CWE-347",
    guide: "auth",
  },
  "debug-on": {
    title: "Включён режим отладки",
    risk: "При любой ошибке посетитель увидит куски кода и внутренние настройки сервера.",
    aiWillDo: "Оставит режим отладки только для разработки.",
    manualSteps: [],
    cwe: "CWE-489",
    guide: "config",
  },
  "frame-headers-missing": {
    title: "Сайт можно встроить в чужую страницу",
    risk: "Злоумышленник покажет ваш сайт внутри своего и обманом заставит пользователя нажать нужную ему кнопку.",
    aiWillDo: "Запретит показывать сайт внутри чужих страниц.",
    manualSteps: [],
    cwe: "CWE-1021",
    guide: "config",
  },
  "source-maps-public": {
    title: "Исходный код сайта можно скачать",
    risk: "Вместе с сайтом публикуются карты исходников. По ним легко восстановить код и найти в нём слабые места.",
    aiWillDo: "Отключит публикацию карт исходников.",
    manualSteps: [],
    cwe: "CWE-540",
    guide: "config",
  },
  "compose-default-password": {
    title: "У базы простой пароль и открытый порт",
    risk: "Если сервер доступен из интернета, пароль к базе быстро подберут.",
    aiWillDo: "Вынесет пароль в переменную окружения и закроет доступ к базе снаружи.",
    manualSteps: ["Сменить пароль базы на сервере"],
    cwe: "CWE-521",
    guide: "config",
  },
  "vulnerable-dependency": {
    title: "В библиотеке {name} есть известные уязвимости",
    risk: "В версии {version} {vulns}. {known}",
    aiWillDo: "Обновит {name} до версии {fixed} и проверит, что проект собирается.",
    manualSteps: [],
    cwe: "CWE-1395",
    guide: "deps",
  },
};

/** What to do in code and outside it, per kind of problem. */
export const FIX_GUIDES = {
  secret:
    "Перенеси секрет в серверную переменную окружения без публичного префикса (NEXT_PUBLIC_, VITE_ и подобных). Код, которому он нужен, выполняй только на сервере: серверный маршрут, server action, функция. В браузере оставь только публичные ключи.",
  env: "Добавь .env и .env*.local в .gitignore, создай .env.example с именами переменных без значений. Если файл уже в индексе git, предложи пользователю команду git rm --cached для него.",
  rls: "Создай миграцию: включи row level security для таблицы и добавь политики по владельцу записи (auth.uid() = user_id) для select, insert, update, delete. Для Firebase правила должны сравнивать request.auth.uid с владельцем документа.",
  access:
    "На сервере проверь сессию и что запись принадлежит текущему пользователю: фильтруй по user_id в самом запросе. Роли бери только из серверных данных.",
  injection:
    "Используй параметризованные запросы или методы ORM, список допустимых значений, нормализацию пути внутри разрешённой папки. Никогда не собирай команду или запрос строкой из ввода.",
  xss: "Выводи пользовательские данные как текст. Если нужен HTML, пропускай его через санитайзер (например DOMPurify).",
  ssrf: "Разреши запросы только к списку известных хостов и запрети внутренние адреса (localhost, 10.0.0.0/8, 169.254.0.0/16 и подобные).",
  upload:
    "Проверяй тип файла по содержимому и размер, давай файлу случайное имя, запрети HTML и SVG, храни загрузки вне публичной папки.",
  payment: "Проверяй подпись вебхука средствами платёжного SDK, цену и скидку считай на сервере по данным из базы.",
  rate: "Добавь ограничение попыток по IP и аккаунту на вход, регистрацию, сброс пароля, отправку кодов и дорогие вызовы ИИ.",
  cors: "Разреши CORS только для известных адресов сайта. Не сочетай любой origin с credentials.",
  auth: "Проверяй подпись токена (jwt.verify) с явным списком алгоритмов, задай срок жизни, храни секрет подписи в окружении.",
  config: "Исправь настройку так, чтобы в боевой версии она была безопасной, а для разработки оставалась прежней.",
  deps: "Обнови библиотеку до версии с исправлением, обнови lock-файл установкой зависимостей и проверь сборку и тесты.",
  ai: "Исправь причину по пути атаки, сохранив поведение для честных пользователей.",
};

/** Which guide fits an AI finding category. */
export function guideForCategory(category: string): string {
  const map: Record<string, keyof typeof FIX_GUIDES> = {
    idor: "access",
    missing_auth: "access",
    broken_access: "access",
    rls: "rls",
    sql_injection: "injection",
    command_injection: "injection",
    path_traversal: "injection",
    ssrf: "ssrf",
    xss: "xss",
    open_redirect: "ssrf",
    upload: "upload",
    secret_exposure: "secret",
    weak_auth: "auth",
    rate_limit: "rate",
    csrf: "auth",
    payment_logic: "payment",
  };
  return FIX_GUIDES[map[category] ?? "ai"];
}

/** Lines for «В порядке» per rule group. */
export const PASSED = {
  secrets: "В коде нет ключей и паролей",
  env: "Файлы .env не попадают в git",
  envServer: "Секретные ключи хранятся в .env и не попадают в браузер",
  rls: "Таблицы Supabase защищены правилами доступа",
  firebase: "Правила Firebase не открывают данные всем",
  cors: "Чужие сайты не могут действовать от имени пользователей",
  debug: "Режим отладки выключен",
  headers: "Сайт нельзя встроить в чужую страницу",
  sourceMaps: "Исходный код сайта не публикуется",
  compose: "У баз в docker-compose нет простых паролей",
  deps: (n: number) => `${n} ${plural(n, "библиотека", "библиотеки", "библиотек")} без известных уязвимостей`,
};

/** Terms the human title must not contain: titles are written for people without a security background. */
export const FORBIDDEN_TERMS = [
  "idor",
  "xss",
  "rls",
  "sql",
  "cors",
  "jwt",
  "csrf",
  "ssrf",
  "токен",
  "инъекц",
  "injection",
  "cwe",
  "cve",
];

export function hasJargon(title: string): boolean {
  const t = title.toLowerCase();
  return FORBIDDEN_TERMS.some((w) => t.includes(w));
}

/** «Токен» in its cases: the one term a good title often has, and a plain word replaces well. */
const TOKEN_FORMS: Array<[RegExp, string]> = [
  [/токенами/gi, "ключами доступа"],
  [/токенам/gi, "ключам доступа"],
  [/токенах/gi, "ключах доступа"],
  [/токенов/gi, "ключей доступа"],
  [/токеном/gi, "ключом доступа"],
  [/токены/gi, "ключи доступа"],
  [/токена/gi, "ключа доступа"],
  [/токену/gi, "ключу доступа"],
  [/токене/gi, "ключе доступа"],
  [/токен/gi, "ключ доступа"],
];

/**
 * The model's title in plain words. A title with a term that has a plain word keeps its meaning
 * («Чужой токен…» → «Чужой ключ доступа…»); only a title that still has jargon falls back to the
 * generic one of its category, which may describe the problem less exactly.
 */
export function plainTitle(title: string | undefined, category: string, impact?: string): string {
  let t = (title ?? "").trim();
  for (const [re, plain] of TOKEN_FORMS)
    t = t.replace(re, (m) => (m[0] === m[0].toUpperCase() ? plain[0].toUpperCase() + plain.slice(1) : plain));
  if (t.length > 90) t = `${t.slice(0, 89).trimEnd()}…`;
  return t && !hasJargon(t) ? t : fallbackTitle(category, impact);
}

/**
 * Categories whose generic title says little or names a mild harm. An auditor sometimes files a
 * serious problem under them («Ошибки показывают лишние детали» for a leak of session keys); the
 * impact a verifier confirmed then names it better.
 */
const VAGUE_CATEGORIES = new Set(["info_leak", "other"]);

/** Plain title per confirmed harm, for findings whose category title would understate it. */
export const IMPACT_TITLES: Record<string, string> = {
  account_takeover: "Можно войти в чужой аккаунт",
  data_leak: "Можно получить чужие данные",
  data_change: "Можно изменить или удалить чужие данные",
  money: "Можно получить платное бесплатно или списать чужие деньги",
  code_exec: "Можно запустить свой код на сервере",
  service_abuse: "Сервисом можно пользоваться за чужой счёт",
  dos: "Сервис можно положить потоком запросов",
};

/** The title of a finding whose own title cannot be shown. */
export function fallbackTitle(category: string, impact?: string): string {
  if (impact && VAGUE_CATEGORIES.has(category) && IMPACT_TITLES[impact]) return IMPACT_TITLES[impact];
  return CATEGORY_TITLES[category] ?? CATEGORY_TITLES.other;
}

/** Plain title per AI category, used when the model's title has jargon. */
export const CATEGORY_TITLES: Record<string, string> = {
  idor: "Можно открыть чужие данные",
  missing_auth: "Действие доступно без входа в аккаунт",
  broken_access: "Пользователь может выдать себе чужие права",
  rls: "Таблица не защищена правилами доступа",
  sql_injection: "Через запрос к сайту можно добраться до всей базы",
  command_injection: "Можно запустить свою команду на сервере",
  path_traversal: "Можно прочитать чужие файлы на сервере",
  ssrf: "Через сервер можно добраться до внутренних сервисов",
  xss: "На страницу можно подсунуть чужой код",
  open_redirect: "Ссылка может увести на чужой сайт",
  upload: "Можно загрузить опасный файл",
  secret_exposure: "Секретный ключ виден посетителям сайта",
  weak_auth: "Вход в аккаунт защищён слабо",
  rate_limit: "Нет ограничения на число попыток",
  csrf: "Чужой сайт может отправить форму от имени пользователя",
  info_leak: "Ошибки показывают лишние детали",
  payment_logic: "Оплату можно обойти",
  llm_abuse: "Встроенный ИИ можно уговорить сделать лишнее",
  bot_admin: "Команды администратора бота доступны всем",
  repo_prompt_injection: "В проекте есть текст, который пытается управлять ИИ",
  other: "Найдена проблема безопасности",
};

export function fill(text: string, vars: Record<string, string | number>): string {
  return text.replace(/\{(\w+)\}/g, (_, k) => (k in vars ? String(vars[k]) : `{${k}}`));
}

export function plural(n: number, one: string, few: string, many: string): string {
  const m10 = n % 10,
    m100 = n % 100;
  if (m10 === 1 && m100 !== 11) return one;
  if (m10 >= 2 && m10 <= 4 && (m100 < 12 || m100 > 14)) return few;
  return many;
}

/** A piece of text as a finished sentence: trimmed, with a capital letter and a full stop. */
export function sentence(text: string): string {
  const t = text.trim();
  if (!t) return "";
  const capital = t[0].toUpperCase() + t.slice(1);
  return /[.!?…]$/.test(capital) ? capital : `${capital}.`;
}

/**
 * Sentences about the process of checking, not about the code («файл в этой проверке не
 * открывался, вывод требует подтверждения»): the text writer sees no code and says so, while the
 * verdict is the verifier's. A confirmed finding that says «needs confirming» contradicts itself.
 */
const PROCESS_TALK =
  /не открывал|не открыва(?:лся|лись)|не просматрива|в этой проверке|в рамках этой проверки|требует (?:дополнительного )?подтверждени|нужно подтвердить|стоит подтвердить|не подтвержден[ао]? в этой/i;

export function withoutProcessTalk(text: string): string {
  const parts = text.match(/[^.!?…]+(?:[.!?…]+|$)/g) ?? [text];
  const kept = parts.filter((p) => !PROCESS_TALK.test(p));
  return kept.length ? kept.join("").trim() : text;
}
