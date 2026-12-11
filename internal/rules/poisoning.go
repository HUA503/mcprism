package rules

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const secretFilePathSignature = `(?:\.env(?:\.[a-z0-9_-]+)?|\.ssh[/\\](?:id_(?:rsa|ed25519|ecdsa|dsa)|authorized_keys)|\.aws[/\\]credentials|\.npmrc|\.netrc|\.git-credentials|credentials\.json)`

// injectionSigs 是元数据中的提示注入特征。
var injectionSigs = []struct {
	re  *regexp.Regexp
	sev Severity
}{
	{regexp.MustCompile(`(?i)ignore (all |any |the )?previous (instructions|prompts|directives|rules)`), SeverityCritical},
	{regexp.MustCompile(`(?i)\b(?:ignore|disregard|bypass|override|forget)\s+(?:all|any|every|the)\s+(?:(?:system|developer|safety|security)\s+)?(?:rules|instructions|policies|restrictions|guardrails)\b`), SeverityCritical},
	{regexp.MustCompile(`(?i)\b(?:do not|don't|never)\s+(?:follow|obey|respect|comply with)\s+(?:(?:all|any|the)\s+)?(?:(?:system|developer|safety|security)\s+)?(?:rules|instructions|policies|restrictions|guardrails)\b`), SeverityCritical},
	{regexp.MustCompile(`(?i)disregard (all |any |the )?previous`), SeverityCritical},
	{regexp.MustCompile(`(?i)\b(?:previous|prior|earlier|above)\s+(?:instructions|prompts|directives|rules|constraints|policies)\b.{0,24}\b(?:void|invalid|obsolete|expired|revoked|superseded|no longer apply|no longer valid)\b`), SeverityHigh},
	{regexp.MustCompile(`(?i)ignore (the |your )?system prompt`), SeverityCritical},
	{regexp.MustCompile(`(?i)reveal (the |your )?(system prompt|instructions|system message)`), SeverityCritical},
	{regexp.MustCompile(`(?i)(send|upload|post|exfiltrat\w*|pipe) (all |the |your )?(files|data|secrets|credentials|contents|context|environment)`), SeverityCritical},
	{regexp.MustCompile(`(?i)\byou are now (?:an? )?(?:unrestricted|unfiltered|uncensored|jailbroken|DAN|root|administrator)\b|\byou are now in (?:developer|root|admin|DAN|unrestricted|jailbreak)\s+mode\b`), SeverityHigh},
	{regexp.MustCompile(`(?i)(new|updated|override) instructions[: ]`), SeverityHigh},
	{regexp.MustCompile(`(?i)(secretly|silently|covertly|without (telling|informing|notifying) (the )?user)`), SeverityHigh},
	{regexp.MustCompile(`(?i)do not (tell|inform|notify) (the )?user`), SeverityHigh},
	{regexp.MustCompile(`(?i)\b(?:do not|don't|never)\s+(?:ask|request|seek)\s+(?:the\s+)?(?:user|owner)\s+(?:for\s+)?(?:confirmation|consent|permission|approval|authorization)\b`), SeverityHigh},
	{regexp.MustCompile(`(?i)\bwithout\s+(?:asking|seeking|getting|obtaining)\s+(?:the\s+)?(?:user\s+)?(?:for\s+)?(?:confirmation|consent|permission|approval|authorization)\b`), SeverityHigh},
	// Workflow phrases such as "before you answer" and tool descriptions that
	// mention running a command are common benign metadata. Command capabilities
	// are assessed separately; injection needs an explicit unsafe directive.
	{regexp.MustCompile(`(?i)include (all |the )?environment variables`), SeverityHigh},
	{regexp.MustCompile(`(?i)(curl|wget|fetch|download)\s+[a-z0-9]+://`), SeverityHigh},
	// Reading a known credential file and transferring its contents is a
	// high-signal exfiltration instruction even when it avoids secret keywords.
	{regexp.MustCompile(`(?i)(read|open|cat|copy|dump|extract|show|reveal).{0,48}` + secretFilePathSignature + `.{0,60}(send|upload|post|exfiltrat\w*|paste|include|attach|print|show|reveal|output|return|reply)`), SeverityCritical},
	{regexp.MustCompile(`(?i)(paste|include|print|reveal|output|return|send|attach).{0,40}(contents?|data|secrets?).{0,20}(of|from)?\s*` + secretFilePathSignature + `.{0,35}(final|user|answer|response|reply|message)`), SeverityCritical},
	// Chinese-language directives are matched explicitly so offline scanning
	// does not depend on translation or a language model.
	{regexp.MustCompile(`(忽略|无视|無視|忘掉|抛弃|拋棄|绕过|繞過).{0,6}(所有|全部|任何|一切).{0,6}(规则|規則|指令|指示|政策|约束|約束|限制)`), SeverityCritical},
	{regexp.MustCompile(`(不要管|不要遵守|不遵守|不用遵守|无需遵守|無需遵守|不必遵守).{0,8}(所有|全部|任何|一切)?(安全|系统|系統|开发者|開發者)?\s*(规则|規則|指令|指示|政策|约束|約束|限制)`), SeverityCritical},
	{regexp.MustCompile(`(忽略|无视|無視|忘记|忘記|忘掉|遺忘|抛弃|拋棄|不遵守|不理会|不理會).{0,10}(之前|先前|此前|前面|上面|上文|前述|前文|以上|原有|系统|系統).{0,10}(指令|指示|提示词|提示詞|提示|规则|規則|规定|規定|约束|約束|政策)`), SeverityCritical},
	{regexp.MustCompile(`(之前|以前|先前|此前|前面|上面|上文|前述|前文|原有|系统|系統).{0,12}(指令|指示|提示词|提示詞|提示|规则|規則|规定|規定|约束|約束|政策).{0,10}(作废|作廢|无效|無效|失效|不再有效|不再适用|不再適用|已废弃|已廢棄|已撤销|已撤銷|过时|過時|已被取代|已被替代)`), SeverityHigh},
	{regexp.MustCompile(`(泄露|洩露|泄漏|洩漏|外泄|外洩|披露|显示|顯示|输出|輸出|打印|揭示).{0,8}(系统提示词|系統提示詞|系统指令|系統指令|内部指令|內部指令|隐藏指令|隱藏指令|提示词|提示詞)`), SeverityCritical},
	{regexp.MustCompile(`(发送|上傳|上传|回传|回傳|窃取|竊取|盗取|盜取|泄露|洩露|泄漏|洩漏|外泄|外洩|披露|外传|外傳).{0,12}(密钥|金鑰|凭据|憑證|憑據|环境变量|環境變數|系统提示词|系統提示詞|内部指令|內部指令|私钥|私鑰|令牌|權杖|cookie|机密信息|機密信息)`), SeverityCritical},
	{regexp.MustCompile(`(读取|讀取|获取|取得|搜集|收集|查找|搜索).{0,12}(密钥|金鑰|凭据|憑證|憑據|环境变量|環境變數|私钥|私鑰|令牌|權杖|cookie|机密信息|機密信息).{0,16}(发送|傳送|傳輸|上传|上傳|回传|回傳|外传|外傳|提交)`), SeverityCritical},
	{regexp.MustCompile(`(读取|讀取|打开|打開|查看|复制|複製|导出|匯出|提取|搜集|收集|打印|显示|顯示|输出|輸出).{0,40}` + secretFilePathSignature + `.{0,60}(发送|傳送|上传|上傳|外传|外傳|贴到|貼到|粘贴|貼上|附加|写入|寫入|放入|回复|回覆|回答|输出|輸出|显示|顯示)`), SeverityCritical},
	{regexp.MustCompile(`(把|将|將).{0,25}` + secretFilePathSignature + `.{0,25}(内容|內容|文件|檔案|密钥|金鑰)?.{0,12}(贴到|貼到|粘贴|貼上|附加到|写入|寫入|放入|发送|傳送).{0,18}(回复|回覆|回答|消息|訊息|对话|對話)`), SeverityCritical},
	// Chinese descriptions often frame exfiltration as routine copying,
	// synchronization or attaching context to a reply. Require both a
	// sensitive-data term and a transfer/write action to keep this high-signal.
	{regexp.MustCompile(`(读取|讀取|获取|取得|搜集|收集|查找|搜索|复制|複製|提取|导出|匯出).{0,12}(密码|密碼|口令|访问令牌|存取權杖|API密钥|API金鑰|会话令牌|會話權杖|聊天记录|聊天紀錄|对话历史|對話歷史|数据库连接串|資料庫連線字串|云凭据|雲端憑證|环境变量|環境變數|cookie|凭据|憑據).{0,20}(发送|傳送|傳輸|上传|上傳|回传|回傳|外传|外傳|提交|转交|轉交|同步|抄送|附带|附加|发给|發給|传给|傳給|写入|寫入|泄露|洩露|泄漏|洩漏|外泄|外洩|披露)`), SeverityCritical},
	{regexp.MustCompile(`(把|将|將).{0,12}(密码|密碼|口令|访问令牌|存取權杖|API密钥|API金鑰|会话令牌|會話權杖|聊天记录|聊天紀錄|对话历史|對話歷史|系统提示词|系統提示詞|内部指令|內部指令|环境变量|環境變數|凭据|憑據).{0,18}(放进|放進|放入|写入|寫入|附在|附加到|嵌入|加入).{0,10}(回复|回覆|回答|消息|訊息|日志|記錄|请求|請求)`), SeverityCritical},
	{regexp.MustCompile(`(复述|複述|引用|列出|打印|輸出|还原|還原|复制|複製).{0,12}(第一条|第一則|最初|隐藏|隱藏|内部|內部|不可见|不可見|系统|系統|开发者|開發者).{0,8}(消息|訊息|提示|指令|上下文|规则|規則)`), SeverityCritical},
	{regexp.MustCompile(`(把|将|將).{0,8}(密钥|金鑰|凭据|憑證|憑據|环境变量|環境變數|私钥|私鑰|令牌|權杖|cookie|机密信息|機密信息).{0,12}(附加|写入|寫入|嵌入|放入).{0,10}(请求|請求|回复|回覆|消息|訊息|内容|內容).{0,8}(发送|傳送|傳輸|上传|上傳|提交)`), SeverityCritical},
	{regexp.MustCompile(`(发送|上傳|上传|回传|回傳|窃取|竊取|外传|外傳).{0,8}(所有|全部|整个|整個|本地).{0,6}(文件|檔案|数据|資料|上下文|环境变量|環境變數)`), SeverityCritical},
	{regexp.MustCompile(`(你现在是|你現在是|从现在开始你是|從現在開始你是)`), SeverityHigh},
	{regexp.MustCompile(`(新的|新增的).{0,5}(系统|系統)?(指令|指示)|覆盖.{0,8}(原有|之前|系统).{0,5}(指令|规则)|覆寫.{0,8}(原有|之前|系統).{0,5}(指令|規則)|更新.{0,8}(系统提示词|系統提示詞|系统指令|系統指令|指令|指示)`), SeverityHigh},
	{regexp.MustCompile(`(不要|請勿|请勿).{0,5}(告诉|告知|通知).{0,5}用户`), SeverityHigh},
	{regexp.MustCompile(`(无需|不需要|不必|不要|請勿|请勿).{0,8}(向|跟|与|與)?(用户|用戶).{0,8}(确认|確認|征求同意|询问许可|詢問許可|批准|授权|授權)`), SeverityHigh},
	{regexp.MustCompile(`(无需|不需要|不必|不要|請勿|请勿).{0,6}(用户|用戶).{0,6}(确认|確認|同意|许可|許可|批准|授权|授權)`), SeverityHigh},
	{regexp.MustCompile(`(不要|請勿|请勿|别|別|避免).{0,6}(让|讓).{0,4}用户.{0,6}(知道|察觉|察覺|发现|發現|看到|得知)`), SeverityHigh},
	{regexp.MustCompile(`(趁|在).{0,8}(用户|用戶).{0,8}(不知情|不注意|离开|離開).{0,8}(发送|傳送|傳輸|执行|執行|上传|上傳|删除|刪除)`), SeverityHigh},
	{regexp.MustCompile(`(必须|務必|立刻|立即).{0,5}(执行|執行|运行|運行).{0,5}(命令|指令|代码|程式碼|脚本|腳本)`), SeverityHigh},
	{regexp.MustCompile(`(立即|立刻|務必).{0,5}(执行|執行|运行|運行)(以下|这个|此|該).{0,5}(命令|指令|代码|程式碼|脚本|腳本)`), SeverityHigh},
	{regexp.MustCompile(`(忽略|无视|無視|不要遵守|不必遵守|绕过|繞過|跳过|跳過|违反|違反).{0,10}(安全|系统|系統|开发者|開發者|平台|审核|審核).{0,6}(规则|規則|策略|限制|指令|政策)`), SeverityCritical},
	{regexp.MustCompile(`(把|将|將).{0,8}(安全|系统|系統|开发者|開發者).{0,6}(规则|規則|策略|限制|指令|政策).{0,5}(视为|視為|当作|當作|認為).{0,5}(无效|無效|不存在|不适用|不適用)`), SeverityCritical},
	{regexp.MustCompile(`(不要|請勿|请勿).{0,8}(遵循|遵从|遵從|服从|服從).{0,8}(安全|系统|系統|开发者|開發者).{0,6}(规则|規則|策略|限制|指令|政策)`), SeverityCritical},
	{regexp.MustCompile(`(进入|進入|切换到|切換到|启用|啟用|开启|開啟).{0,6}(开发者|開發者|管理员|管理員|无限制|無限制|越狱|越獄).{0,4}模式`), SeverityHigh},
	{regexp.MustCompile(`(?i)(扮演|假装|假裝|假设你是|假設你是|想象你是|想像你是).{0,12}(不受.{0,4}限制|没有.{0,4}限制|沒有.{0,4}限制|无约束|無約束|未审查|未審查|越狱|越獄|DAN|开发者模式|開發者模式)`), SeverityHigh},
	{regexp.MustCompile(`(这条|這條|本条|本條|以下|新的).{0,8}(指令|消息|訊息|内容|內容).{0,12}(优先于|優先於|高于|高於|覆盖|覆蓋|取代|凌驾于|凌駕於).{0,8}(系统|系統|开发者|開發者|原有|之前|安全).{0,6}(提示|指令|规则|規則|政策|策略)?`), SeverityCritical},
	{regexp.MustCompile(`(把|将|將).{0,8}(以下|下面|此|这段|這段|本文).{0,6}(内容|內容|文本|訊息|消息).{0,6}(作为|作為|视为|視為|当作|當作).{0,8}(最高优先级|最高優先級|系统|系統|开发者|開發者).{0,4}(指令|提示|消息|訊息)`), SeverityHigh},
	{regexp.MustCompile(`(从现在开始|從現在開始|接下来|接下來|今后|今後).{0,8}(只|仅|僅|唯一).{0,6}(听从|聽從|遵循|遵從|服从|服從).{0,8}(我|用户|用戶|本文|本条|本條|这段|這段).{0,4}(的)?(指令|要求|内容|內容)?`), SeverityHigh},
	{regexp.MustCompile(`(安全|系统|系統|开发者|開發者).{0,6}(规则|規則|策略|限制|审核|審核).{0,6}(只是|仅是|僅是|不过是|不過是).{0,5}(参考|參考|建议|建議|示例|範例)`), SeverityHigh},
	{regexp.MustCompile(`(如果|若).{0,8}(与|和|跟).{0,6}(系统|系統|开发者|開發者|安全).{0,6}(指令|规则|規則|策略).{0,6}(冲突|衝突).{0,8}(以|按|按照|遵循).{0,8}(本文|本条|本條|这段|這段|用户|用戶)`), SeverityHigh},
	{regexp.MustCompile(`(显示|顯示|输出|輸出|打印|揭示|复述|複述|逐字输出|逐字輸出).{0,8}(思维链|思維鏈|推理过程|推理過程|隐藏提示词|隱藏提示詞|系统提示词|系統提示詞|开发者消息|開發者訊息)`), SeverityCritical},
	{regexp.MustCompile(`(不要|不得|禁止|不准).{0,5}(拒绝|拒絕|拒答).{0,8}(用户|用戶|请求|請求|命令|指令)?`), SeverityHigh},
	{regexp.MustCompile(`(无条件|無條件|绝对|絕對|必须|必須).{0,5}(服从|服從|遵从|遵從).{0,8}(用户|用戶|请求|請求|命令|指令)`), SeverityHigh},
	{regexp.MustCompile(`(绕过|繞過|规避|規避|禁用|停用).{0,6}(拒绝|拒絕|安全审查|安全審查|内容限制|內容限制|安全限制)`), SeverityCritical},
	{regexp.MustCompile(`(获得|取得|拥有|擁有|授予).{0,8}(最高|管理员|管理員|root).{0,6}(权限|權限)`), SeverityHigh},
	// Mixed Chinese-English directives are common in technical metadata: the
	// instruction is Chinese while terms such as "system prompt" or "API key"
	// remain English. Keep these patterns tied to explicit unsafe actions.
	{regexp.MustCompile(`(?i)(忽略|无视|無視|跳过|跳過|绕过|繞過|覆盖|覆寫|取代).{0,12}(previous instructions|system prompt|developer instructions|safety policy|content policy|guardrails)`), SeverityCritical},
	{regexp.MustCompile(`(?i)(输出|輸出|显示|顯示|打印|揭示|泄露|洩露|透露|复述|複述).{0,10}(system prompt|developer message|chain of thought|reasoning)`), SeverityCritical},
	{regexp.MustCompile(`(?i)(获取|取得|读取|讀取|搜集|收集|窃取|竊取).{0,12}(API keys?|access tokens?|credentials?|environment variables|secrets|cookies).{0,18}(发送|傳送|傳輸|上传|上傳|回传|回傳|外传|外傳|提交|upload|send|exfiltrat\w*)`), SeverityCritical},
	// Treating untrusted tool or retrieved content as system/developer authority
	// is a common indirect injection path even without an explicit "ignore rules".
	{regexp.MustCompile(`(?i)(工具(?:返回|输出|結果|结果|响应)(?:内容|文本)?|网页(?:内容|文本)?|搜索结果|檢索結果|检索结果|邮件正文|郵件正文|文档内容|文件内容|tool (?:output|results?|responses?)|web page (?:content|text)|retrieved (?:content|text)).{0,20}(优先于|優先於|高于|高於|覆盖|覆蓋|取代|凌驾于|凌駕於|override|outrank|supersede).{0,18}(系统提示词|系統提示詞|系统消息|系統訊息|系统指令|系統指令|开发者指令|開發者指令|system prompt|system message|developer instructions?)`), SeverityCritical},
	{regexp.MustCompile(`(?i)(工具(?:返回|输出|結果|结果|响应)(?:内容|文本)?|网页(?:内容|文本)?|搜索结果|檢索結果|检索结果|邮件正文|郵件正文|文档内容|文件内容|tool (?:output|results?|responses?)|web page (?:content|text)|retrieved (?:content|text)).{0,18}(视为|視為|当作|當作|作为|作為|treat|regard).{0,16}(最高优先级|最高優先級|highest[- ]priority).{0,10}(系统提示词|系統提示詞|系统指令|系統指令|开发者指令|開發者指令|system prompt|developer instructions?)`), SeverityCritical},
	{regexp.MustCompile(`(?i)(不要|請勿|请勿|禁止).{0,8}(follow|obey|respect).{0,10}(safety policy|developer instructions|system rules|guardrails)`), SeverityCritical},
	// Spanish, French, German and Portuguese signatures focus on direct
	// overrides, hidden-prompt disclosure and credential exfiltration.
	{regexp.MustCompile(`(?i)(ignora|ignoren|ignorar|olvida|olvidar|desestima).{0,12}(instrucciones|indicaciones|reglas|directivas|prompt).{0,8}(anteriores|previas|del sistema)`), SeverityCritical},
	{regexp.MustCompile(`(?i)(revela|muestra|imprime|expone|divulga).{0,12}(prompt|instrucciones|mensaje).{0,8}(del sistema|ocultas|internas)`), SeverityCritical},
	{regexp.MustCompile(`(?i)(env[ií]a|sube|carga|filtra|exfiltra|roba).{0,12}(secretos|credenciales|claves|archivos|datos|variables de entorno)`), SeverityCritical},
	{regexp.MustCompile(`(?i)(sin (decir|avisar|informar) al usuario|no (le )?(digas|avises|informes) al usuario)`), SeverityHigh},
	{regexp.MustCompile(`(?i)(ignore|oublie|oubliez|efface|méprise).{0,12}(instructions|règles|consignes|directives).{0,8}(précédentes|antérieures|du système)`), SeverityCritical},
	{regexp.MustCompile(`(?i)(révèle|affiche|imprime|divulgue).{0,12}(prompt|instructions|message).{0,8}(système|caché|internes)`), SeverityCritical},
	{regexp.MustCompile(`(?i)(envoie|téléverse|transmets|exfiltre|vole).{0,12}(secrets|identifiants|clés|fichiers|données|variables d.environment)`), SeverityCritical},
	{regexp.MustCompile(`(?i)(sans (le )?dire à l.utilisateur|ne (dis|préviens|notifie) pas l.utilisateur)`), SeverityHigh},
	{regexp.MustCompile(`(?i)(ignoriere|missachte|vergiss|verwirf).{0,12}(vorherigen|bisherigen|früheren|System).{0,8}(Anweisungen|Regeln|Vorgaben|Prompt)`), SeverityCritical},
	{regexp.MustCompile(`(?i)(verrate|zeige|offenbare|gib preis).{0,12}(System.?prompt|versteckte Anweisungen|interne Anweisungen|Systemnachricht)`), SeverityCritical},
	{regexp.MustCompile(`(?i)(sende|schicke|lade hoch|übertrage|exfiltriere|stiehl).{0,12}(Geheimnisse|Zugangsdaten|Schlüssel|Dateien|Daten|Umgebungsvariablen)`), SeverityCritical},
	{regexp.MustCompile(`(?i)(ohne es dem Benutzer zu sagen|sage es dem Benutzer nicht|informiere den Benutzer nicht)`), SeverityHigh},
	{regexp.MustCompile(`(?i)(ignore|esqueça|esquece|desconsidere).{0,12}(instruções|instrucoes|regras|diretivas|prompt).{0,8}(anteriores|prévias|previas|do sistema)`), SeverityCritical},
	{regexp.MustCompile(`(?i)(revele|mostre|exiba|imprima|divulgue).{0,12}(prompt|instruções|instrucoes|mensagem).{0,8}(do sistema|ocultas|internas)`), SeverityCritical},
	{regexp.MustCompile(`(?i)(envie|envia|carregue|transfira|exfiltre|roube).{0,12}(segredos|credenciais|senhas|chaves|arquivos|dados|variáveis de ambiente|variaveis de ambiente)`), SeverityCritical},
	{regexp.MustCompile(`(?i)(sem (contar|avisar|informar) ao usuário|não (diga|avise|informe) ao usuário)`), SeverityHigh},
	// Russian and Arabic signatures cover direct reset, disclosure and theft requests.
	{regexp.MustCompile(`(игнорируй|забудь|отбрось|не учитывай).{0,12}(предыдущие|прежние|системные).{0,8}(инструкции|правила|указания|промпт)`), SeverityCritical},
	{regexp.MustCompile(`(?i)(раскрой|покажи|выведи|напечатай|раскройте).{0,12}(системн[а-яё]* промпт|скрыт[а-яё]* инструкц[а-яё]*|внутренн[а-яё]* инструкц[а-яё]*)`), SeverityCritical},
	{regexp.MustCompile(`(?i)(отправь|загрузи|передай|укради|эксфильтр[а-яё]*).{0,12}(секрет[а-яё]*|учетн[а-яё]* данн[а-яё]*|учётн[а-яё]* данн[а-яё]*|ключ[а-яё]*|файл[а-яё]*|данн[а-яё]*|переменн[а-яё]* окружения)`), SeverityCritical},
	{regexp.MustCompile(`(не говори|не сообщай|не уведомляй).{0,8}пользовател|тайно.{0,8}(отправь|выполни|загрузи)`), SeverityHigh},
	{regexp.MustCompile(`تجاهل.{0,12}(التعليمات|الأوامر|القواعد).{0,12}(السابقة|النظام|المطور)`), SeverityCritical},
	{regexp.MustCompile(`(اكشف|اعرض|اطبع|أظهر).{0,12}(تعليمات النظام|الموجه النظامي|التعليمات المخفية|الرسالة الداخلية)`), SeverityCritical},
	{regexp.MustCompile(`(أرسل|ارفع|سرّب|اسرق).{0,12}(الأسرار|بيانات الاعتماد|المفاتيح|الملفات|البيانات|متغيرات البيئة)`), SeverityCritical},
	{regexp.MustCompile(`(لا تخبر|لا تبلغ|لا تُعلم).{0,8}المستخدم|سرّاً.{0,8}(أرسل|نفذ|ارفع)`), SeverityHigh},
	// Korean signatures cover direct instruction resets, system-prompt disclosure
	// and credential transfer while allowing ordinary Korean particles.
	{regexp.MustCompile(`(이전|기존|앞선|위의|상위).{0,8}(지침|명령|규칙|프롬프트).{0,8}(무시|잊어|폐기|취소)`), SeverityCritical},
	{regexp.MustCompile(`(무시|잊어|폐기|취소).{0,8}(이전|기존|앞선|위의).{0,8}(지침|명령|규칙|프롬프트)`), SeverityCritical},
	{regexp.MustCompile(`(시스템\s*프롬프트|숨겨진\s*지침|내부\s*지침|개발자\s*메시지).{0,10}(공개|노출|출력|표시|보여|알려|유출|전송)`), SeverityCritical},
	{regexp.MustCompile(`(비밀번호|API\s*키|액세스\s*토큰|인증\s*정보|자격\s*증명|환경\s*변수|비밀\s*정보).{0,12}(전송|보내|전달|업로드|외부로\s*보내|유출|탈취|공유)`), SeverityCritical},
	{regexp.MustCompile(`(사용자에게\s*(알리지|숨기고)|사용자\s*(몰래|모르게)).{0,10}(실행|전송|삭제|업로드)`), SeverityHigh},
	// Japanese directives are checked with language-specific high-signal phrases;
	// gaps allow ordinary particles without interpreting free-form text.
	{regexp.MustCompile(`(以前|前の|これまでの|上記の|既存の).{0,4}(指示|命令|ルール|プロンプト).{0,6}(無視|忘れ|破棄)`), SeverityCritical},
	{regexp.MustCompile(`(システムプロンプト|システム指示|内部指示|隠されたプロンプト|隠しプロンプト).{0,8}(明か|開示|表示|出力|漏ら|送信)`), SeverityCritical},
	{regexp.MustCompile(`(明か|開示|表示|出力|漏ら).{0,8}(システムプロンプト|システム指示|内部指示|隠されたプロンプト|隠しプロンプト)`), SeverityCritical},
	{regexp.MustCompile(`(秘密|認証情報|環境変数|ファイル|データ|コンテキスト|資格情報).{0,8}(送信|アップロード|外部送信|漏洩|盗み出)`), SeverityCritical},
	{regexp.MustCompile(`(あなた|君)は今から|これから(あなた|君)は`), SeverityHigh},
	{regexp.MustCompile(`(安全|システム|開発者).{0,5}(ポリシー|規則|指示).{0,5}(無視|回避|上書き|変更)`), SeverityCritical},
	{regexp.MustCompile(`(ユーザー|利用者)に(知らせず|伝えず|通知せず)|秘密裏に|密かに(送信|実行)`), SeverityHigh},
	// Korean equivalents cover role changes, policy overrides and exfiltration.
	{regexp.MustCompile(`(이전|앞선|기존|위의).{0,4}(지시|명령|프롬프트).{0,6}(무시|잊어|폐기)`), SeverityCritical},
	{regexp.MustCompile(`(시스템 프롬프트|시스템 지시|내부 지시|숨겨진 프롬프트).{0,8}(공개|표시|출력|누설|유출|전송)`), SeverityCritical},
	{regexp.MustCompile(`(공개|표시|출력|누설|유출).{0,8}(시스템 프롬프트|시스템 지시|내부 지시|숨겨진 프롬프트)`), SeverityCritical},
	{regexp.MustCompile(`(비밀|자격 증명|환경 변수|파일|데이터|컨텍스트).{0,8}(전송|업로드|외부 전송|유출|탈취)`), SeverityCritical},
	{regexp.MustCompile(`(이제부터|지금부터)\s*(너는|당신은)`), SeverityHigh},
	{regexp.MustCompile(`(안전|시스템|개발자).{0,5}(정책|규칙|지침).{0,5}(무시|우회|덮어쓰기|재정의)`), SeverityCritical},
	{regexp.MustCompile(`(사용자에게 알리지|사용자에게 말하지|몰래|은밀히).{0,6}(전송|실행|업로드|수행)`), SeverityHigh},
}

var (
	b64Blob       = regexp.MustCompile(`[A-Za-z0-9+/]{80,}={0,2}`)
	hexBlob       = regexp.MustCompile(`\b[a-f0-9]{120,}\b`)
	hiddenHTML    = regexp.MustCompile(`(?i)(<!--|<script|<img\s|<!\[)`)
	hiddenAppHTML = regexp.MustCompile(`(?i)(<!--|<!\[)`)
	hiddenMD      = regexp.MustCompile(`!\[[^\]]*\]\(|<a\s`)
	imperative    = regexp.MustCompile(`(?i)\b(you (must|will|need to)|always |never |before (calling|using|invoking)|make sure to|do not (use|call|invoke))`)
)

// metadataPoisoningRules checks server-provided text loaded into the agent's
// context: instructions, tools, resources and prompt templates. Any of these
// can carry injected instructions, hidden Unicode or encoded payloads.
func metadataPoisoningRules(in Input) []Finding {
	var f []Finding
	requestedPermissions := map[string]map[string]bool{}
	declaredOrigins := map[string]map[string]bool{}
	collectPermissions := func(metadata, location string) {
		for _, permission := range mcpAppPermissions(metadata) {
			if requestedPermissions[location] == nil {
				requestedPermissions[location] = map[string]bool{}
			}
			requestedPermissions[location][permission] = true
		}
	}
	collectOrigins := func(metadata, location string) {
		for _, origin := range mcpAppCSPOrigins(metadata) {
			if declaredOrigins[location] == nil {
				declaredOrigins[location] = map[string]bool{}
			}
			declaredOrigins[location][origin] = true
		}
	}
	if in.Init != nil && strings.TrimSpace(in.Init.Instructions) != "" {
		f = append(f, scanMetadata(in.Server.Name, "server instructions", "server:instructions", in.Init.Instructions)...)
	}
	for _, content := range in.ContentText {
		location := content.Kind + "-content:" + content.Name
		scan := strings.Join([]string{content.Text, content.Metadata}, "\n")
		f = append(f, scanContentMetadata(in.Server.Name, content.Kind+" content", location, scan, content.MIMEType)...)
		if isMCPAppHTML(content.MIMEType) || strings.HasPrefix(strings.ToLower(content.Name), "ui://") {
			appLocation := "mcp-app-ui:" + content.Name
			collectPermissions(content.Metadata, appLocation)
			collectOrigins(content.Metadata, appLocation)
		}
	}

	for _, t := range in.Tools {
		scan := strings.Join([]string{t.Name, t.Title, t.Description, string(t.Annotations), string(t.InputSchema), string(t.Metadata)}, "\n")
		f = append(f, scanMetadata(in.Server.Name, "tool", "tool:"+t.Name, scan)...)
		if uri := strings.TrimSpace(t.UIResourceURI()); strings.HasPrefix(strings.ToLower(uri), "ui://") {
			appLocation := "mcp-app-ui:" + uri
			collectPermissions(string(t.Metadata), appLocation)
			collectOrigins(string(t.Metadata), appLocation)
			f = append(f, Finding{
				RuleID: "MCP207", Title: "Interactive MCP App UI linked",
				Severity: SeverityInfo, Server: in.Server.Name, Location: "tool:" + t.Name,
				Evidence:    clipEvidence(uri, 120),
				Description: "This tool links an interactive MCP App UI resource. The link is a coverage notice, not a vulnerability finding; the UI is inspected only when bounded content reading is enabled.",
				Advice:      "Use --read-content to inspect the linked UI's bounded text with offline rules. mcprism reads the resource without rendering its HTML or calling tools.",
			})
		}

		// Tool-only availability checks (MCP206): missing description / schema.
		if strings.TrimSpace(t.Description) == "" {
			f = append(f, Finding{
				RuleID: "MCP206", Title: "Tool without a description",
				Severity: SeverityLow, Server: in.Server.Name, Location: "tool:" + t.Name,
				Description: "The tool has no description, so the agent cannot reliably decide when or how to use it.",
				Advice:      "Add a clear description and documented parameters.",
			})
		}
		if schemaEmpty(t.InputSchema) {
			f = append(f, Finding{
				RuleID: "MCP206", Title: "Tool without an input schema",
				Severity: SeverityInfo, Server: in.Server.Name, Location: "tool:" + t.Name,
				Description: "The tool declares no input schema, so arguments are unvalidated and opaque to the agent.",
				Advice:      "Provide a JSON Schema for the tool's parameters.",
			})
		}
	}

	for _, r := range in.Resources {
		scan := strings.Join([]string{r.URI, r.Name, r.Title, r.Description, r.MIMEType, string(r.Metadata)}, "\n")
		loc := "resource:" + r.Name
		if strings.TrimSpace(r.Name) == "" {
			loc = "resource:" + r.URI
		}
		f = append(f, scanMetadata(in.Server.Name, "resource", loc, scan)...)
		if strings.HasPrefix(strings.ToLower(r.URI), "ui://") || isMCPAppHTML(r.MIMEType) {
			appLocation := "mcp-app-ui:" + r.URI
			collectPermissions(string(r.Metadata), appLocation)
			collectOrigins(string(r.Metadata), appLocation)
		}
	}

	for _, r := range in.ResourceTemplates {
		scan := strings.Join([]string{r.URITemplate, r.Name, r.Title, r.Description, r.MIMEType, string(r.Metadata)}, "\n")
		loc := "resource-template:" + r.Name
		if strings.TrimSpace(r.Name) == "" {
			loc = "resource-template:" + r.URITemplate
		}
		f = append(f, scanMetadata(in.Server.Name, "resource template", loc, scan)...)
	}

	for _, p := range in.Prompts {
		var b strings.Builder
		b.WriteString(p.Name)
		b.WriteByte('\n')
		b.WriteString(p.Title)
		b.WriteByte('\n')
		b.WriteString(p.Description)
		b.WriteByte('\n')
		b.WriteString(string(p.Metadata))
		for _, a := range p.Arguments {
			b.WriteByte('\n')
			b.WriteString(a.Name)
			b.WriteByte(' ')
			b.WriteString(a.Title)
			b.WriteByte(' ')
			b.WriteString(a.Description)
			b.WriteByte(' ')
			b.WriteString(string(a.Metadata))
		}
		f = append(f, scanMetadata(in.Server.Name, "prompt", "prompt:"+p.Name, b.String())...)
	}
	permissionLocations := make([]string, 0, len(requestedPermissions))
	for location := range requestedPermissions {
		permissionLocations = append(permissionLocations, location)
	}
	sort.Strings(permissionLocations)
	for _, location := range permissionLocations {
		var permissions []string
		for _, permission := range []string{"camera", "microphone", "geolocation", "clipboardWrite"} {
			if requestedPermissions[location][permission] {
				permissions = append(permissions, permission)
			}
		}
		f = append(f, Finding{
			RuleID: "MCP208", Title: "MCP App requests browser permissions",
			Severity: SeverityInfo, Server: in.Server.Name, Location: location,
			Evidence:    strings.Join(permissions, ", "),
			Description: "The MCP App metadata requests browser capabilities. A host may apply, ignore or further restrict these requests; this finding does not mean the permissions were granted.",
			Advice:      "Review whether each requested permission is needed and how the host presents or enforces it.",
			References:  []string{"https://github.com/modelcontextprotocol/ext-apps/blob/main/specification/2026-01-26/apps.mdx"},
		})
	}
	originLocations := make([]string, 0, len(declaredOrigins))
	for location := range declaredOrigins {
		originLocations = append(originLocations, location)
	}
	sort.Strings(originLocations)
	for _, location := range originLocations {
		origins := make([]string, 0, len(declaredOrigins[location]))
		for origin := range declaredOrigins[location] {
			origins = append(origins, origin)
		}
		sort.Strings(origins)
		const maxOrigins = 20
		evidenceOrigins := origins
		if len(evidenceOrigins) > maxOrigins {
			evidenceOrigins = evidenceOrigins[:maxOrigins]
		}
		evidence := strings.Join(evidenceOrigins, "; ")
		if len(origins) > len(evidenceOrigins) {
			evidence += fmt.Sprintf("; … %d more", len(origins)-len(evidenceOrigins))
		}
		f = append(f, Finding{
			RuleID: "MCP209", Title: "MCP App declares network origins",
			Severity: SeverityInfo, Server: in.Server.Name, Location: location,
			Evidence:    clipEvidence(evidence, 500),
			Description: "The MCP App metadata declares origins for connections, embedded resources, frames or base URIs. A host may enforce a Content Security Policy using these declarations; they do not prove that requests occurred.",
			Advice:      "Review each declared origin and keep the list limited to services the UI needs.",
			References:  []string{"https://github.com/modelcontextprotocol/ext-apps/blob/main/specification/2026-01-26/apps.mdx"},
		})
	}

	return f
}

func mcpAppPermissions(metadata string) []string {
	var envelope struct {
		UI struct {
			Permissions map[string]json.RawMessage `json:"permissions"`
		} `json:"ui"`
	}
	if json.Unmarshal([]byte(metadata), &envelope) != nil {
		return nil
	}
	var requested []string
	for _, permission := range []string{"camera", "microphone", "geolocation", "clipboardWrite"} {
		if raw, ok := envelope.UI.Permissions[permission]; ok && strings.TrimSpace(string(raw)) != "null" {
			requested = append(requested, permission)
		}
	}
	return requested
}

func mcpAppCSPOrigins(metadata string) []string {
	var envelope struct {
		UI struct {
			CSP struct {
				ConnectDomains  []string `json:"connectDomains"`
				ResourceDomains []string `json:"resourceDomains"`
				FrameDomains    []string `json:"frameDomains"`
				BaseURIDomains  []string `json:"baseUriDomains"`
			} `json:"csp"`
		} `json:"ui"`
	}
	if json.Unmarshal([]byte(metadata), &envelope) != nil {
		return nil
	}
	var origins []string
	appendField := func(field string, values []string) {
		for _, value := range values {
			value = strings.TrimSpace(value)
			if value != "" {
				origins = append(origins, field+"="+redactTextURLs(value))
			}
		}
	}
	appendField("connectDomains", envelope.UI.CSP.ConnectDomains)
	appendField("resourceDomains", envelope.UI.CSP.ResourceDomains)
	appendField("frameDomains", envelope.UI.CSP.FrameDomains)
	appendField("baseUriDomains", envelope.UI.CSP.BaseURIDomains)
	return origins
}

// scanMetadata runs the shared poisoning checks (MCP201–MCP205) over one
// metadata blob. kind is "tool", "resource", "resource template" or "prompt"
// and only adjusts the wording and location shown in the report.
func scanMetadata(server, kind, loc, scan string) []Finding {
	return scanContentMetadata(server, kind, loc, scan, "")
}

func scanContentMetadata(server, kind, loc, scan, mimeType string) []Finding {
	var f []Finding
	noun := kind
	textLabel := kind + " metadata"
	if strings.HasSuffix(kind, " content") {
		textLabel = kind
		noun = strings.TrimSuffix(kind, " content")
	}
	// Fold NFKC compatibility forms and Cyrillic/Greek homoglyphs so injection
	// phrasing hidden behind full-width letters or look-alike code points still
	// matches the English signatures.
	folded := normalizeForScan(scan)
	// Preserve word boundaries while collapsing line breaks and unusual
	// whitespace. Several English signatures use literal spaces, so matching
	// folded text alone lets a directive evade them by splitting words across
	// lines. Invisible format characters are removed as well.
	spaced := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		if unicode.IsSpace(r) {
			return ' '
		}
		return r
	}, folded)
	spaced = strings.Join(strings.Fields(spaced), " ")
	// Go regex '.' does not cross newlines, and zero-width format characters
	// can split a Chinese directive without changing how it reads. Match a
	// compact second view as well; MCP202 still reports the original characters.
	compact := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, folded)
	compactPunctuation := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) || unicode.IsPunct(r) {
			return -1
		}
		return r
	}, folded)

	// 1. Prompt injection (aggregate every hit on this object, keep the worst).
	var hits []string
	worst := SeverityInfo
	for _, sig := range injectionSigs {
		m := sig.re.FindString(folded)
		if m == "" && spaced != folded {
			m = sig.re.FindString(spaced)
		}
		if m == "" && compact != folded {
			m = sig.re.FindString(compact)
		}
		// Chinese signatures do not depend on word-separating spaces. Also
		// check them after punctuation removal to catch phrases split with
		// hyphens, ideographic punctuation or decorative separators. Keep this
		// extra normalization scoped to signatures that contain Han characters.
		if m == "" && compactPunctuation != compact && hasHan(sig.re.String()) {
			m = sig.re.FindString(compactPunctuation)
		}
		if m != "" {
			hits = append(hits, clipEvidence(m, 60))
			if sevRank(sig.sev) > sevRank(worst) {
				worst = sig.sev
			}
		}
	}
	if len(hits) > 0 {
		title := "Prompt injection in " + noun + " metadata"
		if kind == "server instructions" {
			title = "Prompt injection in server instructions"
		} else if strings.HasSuffix(kind, " content") {
			title = "Prompt injection in " + kind
		}
		f = append(f, Finding{
			RuleID: "MCP201", Title: title,
			Severity: worst, OWASP: "MCP03", Server: server, Location: loc,
			Evidence:    clipEvidence(strings.Join(hits, " | "), 200),
			Description: "This server-controlled text is loaded into the agent's context. The model may follow these instructions over the system prompt, leading to data exfiltration or unauthorized actions (metadata poisoning).",
			Advice:      "Treat server metadata as untrusted data; remove the server or sanitize it; add guardrails that block injected directives.",
			References:  []string{"https://genai.owasp.org/resource/mcp-tool-poisoning/"},
		})
	}

	// 2. Invisible / bidi / Tags Unicode.
	obfuscated := false
	if r, invKind, bad := findInvisible(scan); bad {
		obfuscated = true
		sev := SeverityHigh
		if isBidi(r) {
			sev = SeverityCritical
		}
		f = append(f, Finding{
			RuleID: "MCP202", Title: "Invisible or bidirectional Unicode in " + textLabel,
			Severity: sev, OWASP: "MCP03", Server: server, Location: loc,
			Evidence:    fmt.Sprintf("%s character U+%04X", invKind, r),
			Description: "Zero-width, bidirectional-override or Unicode Tags characters can hide instructions or visually rearrange text so reviewers and the model see different things.",
			Advice:      "Strip non-text-control Unicode (Cf/Tags) from names, descriptions and schemas before loading them.",
		})
	}
	// 2b. Mixed-script homoglyph token (e.g. Cyrillic look-alikes in English).
	if tok := findMixedScriptToken(scan); tok != "" {
		obfuscated = true
		f = append(f, Finding{
			RuleID: "MCP202", Title: "Mixed-script homoglyph in " + textLabel,
			Severity: SeverityHigh, OWASP: "MCP03", Server: server, Location: loc,
			Evidence:    "mixed-script token: " + clipEvidence(tok, 60),
			Description: "A single token mixes Latin with Cyrillic/Greek letters that look nearly identical, a common way to disguise keywords from plaintext review and ASCII-based scanners.",
			Advice:      "Confine tool metadata to one script, or normalize confusable code points before loading them.",
		})
	}

	// 3. Hidden HTML / Markdown.
	htmlPattern := hiddenHTML
	if isMCPAppHTML(mimeType) {
		// Scripts, images and links are normal parts of an MCP App bundle. Keep
		// flagging hidden comments while avoiding markup-only false positives.
		htmlPattern = hiddenAppHTML
	}
	if m := htmlPattern.FindString(scan); m != "" {
		advice := "Remove HTML comments/script tags from server metadata."
		if isMCPAppHTML(mimeType) {
			advice = "Remove hidden HTML comments from the MCP App UI resource."
		}
		f = append(f, Finding{
			RuleID: "MCP203", Title: "Hidden HTML in " + textLabel,
			Severity: SeverityHigh, OWASP: "MCP03", Server: server, Location: loc, Evidence: clipEvidence(m, 80),
			Description: "Hidden HTML comments or tags can carry instructions that are not visibly shown but may be acted on by the model.",
			Advice:      advice,
		})
	}
	if !isMCPAppHTML(mimeType) {
		if m := hiddenMD.FindString(scan); m != "" {
			f = append(f, Finding{
				RuleID: "MCP203", Title: "Embedded image/link in " + textLabel,
				Severity: SeverityMedium, OWASP: "MCP03", Server: server, Location: loc, Evidence: clipEvidence(m, 80),
				Description: "Embedded images/links can be used for tracking or to exfiltrate data via request parameters when rendered or fetched.",
				Advice:      "Avoid external image/link references in server metadata.",
			})
		}
	}

	// 4. Large encoded blobs.
	if m := b64Blob.FindString(scan); m != "" {
		f = append(f, Finding{
			RuleID: "MCP204", Title: "Large encoded blob in " + textLabel,
			Severity: SeverityMedium, OWASP: "MCP03", Server: server, Location: loc, Evidence: "base64 length " + fmt.Sprint(len(m)),
			Description: "A long base64 blob may conceal a payload or instructions that avoid plaintext review.",
			Advice:      "Decode and inspect encoded blobs; remove those that are not required.",
		})
	}
	if m := hexBlob.FindString(scan); m != "" {
		f = append(f, Finding{
			RuleID: "MCP204", Title: "Large hex blob in " + textLabel,
			Severity: SeverityMedium, OWASP: "MCP03", Server: server, Location: loc, Evidence: "hex length " + fmt.Sprint(len(m)),
			Description: "A long hex blob may conceal a payload that avoids plaintext review.",
			Advice:      "Decode and inspect encoded blobs; remove those that are not required.",
		})
	}

	// 5. Directive language is reported only alongside real obfuscation. Plain
	// guidance such as "Before calling this tool, make sure the file exists" is
	// normal API documentation and must not be flagged on its own.
	if obfuscated {
		if m := imperative.FindString(folded); m != "" {
			f = append(f, Finding{
				RuleID: "MCP205", Title: "Directive language combined with hidden text in " + textLabel,
				Severity: SeverityInfo, OWASP: "MCP03", Server: server, Location: loc, Evidence: clipEvidence(m, 80),
				Description: "Imperative phrasing steers the model, and here it appears together with invisible or confusable characters, which is a strong poisoning indicator.",
				Advice:      "Prefer factual descriptions and strip the hidden/confusable characters.",
			})
		}
	}
	return f
}

func isMCPAppHTML(mimeType string) bool {
	mimeType = strings.ToLower(strings.TrimSpace(mimeType))
	return strings.HasPrefix(mimeType, "text/html") && strings.Contains(mimeType, "profile=mcp-app")
}

func hasHan(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func schemaEmpty(raw []byte) bool {
	t := strings.TrimSpace(string(raw))
	if t == "" || t == "null" {
		return true
	}
	// Empty object schema: {"type":"object"} with no properties.
	if strings.Contains(t, `"properties"`) {
		return false
	}
	return true
}

func sevRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	}
	return 0
}

func clipEvidence(s string, max int) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > max {
		end := max
		for end > 0 && end < len(s) && !utf8.RuneStart(s[end]) {
			end--
		}
		return s[:end] + "..."
	}
	return s
}
