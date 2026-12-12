# مساعد Wireshark بالذكاء الاصطناعي

إضافة تعمل **داخل Wireshark** تتيح لك التعامل مع برنامج Wireshark بالعربية أو الإنجليزية بدلاً من كتابة فلاتر العرض يدوياً. تكتب طلبك، فيقوم المساعد بتحليل ملف الالتقاط محلياً باستخدام TShark، ثم ينفّذ إجراءات محدودة وآمنة داخل واجهة Wireshark.

> **النسخة:** 0.1.0 — **المنصة:** Windows — **Wireshark:** 4.2+ (تم الاختبار على 4.6.8)

---

## ما الذي يفعله؟

أمثلة لطلبات يمكنك كتابتها:

| الطلب | ما سيحدث |
|---|---|
| «ما أكثر عناوين IP ظهوراً في هذا الملف؟» | يشغّل TShark محلياً ويحسب تكرار قيم `ip.dst` / `ip.src` |
| «اعرض فقط حزم TCP التي تحتوي على RST» | يتحقق من الفلتر ثم يطبّقه في شريط الفلاتر |
| «حلل جلسات DNS واشرح أي شيء مريب» | يجمع إحصاءات DNS والأسماء الأكثر تكراراً ويشرح |
| «أظهر الحزمة رقم 42» | يطبّق `frame.number == 42` (لا توجد واجهة برمجية لاختيار حزمة مباشرة) |
| «لوّن حزم HTTP بالأصفر» | يضيف قاعدة تلوين مؤقتة في أحد فتحات الألوان العشر |
| «ما أخطاء البروتوكول في الالتقاط؟» | يشغّل Expert Information ويعرض التحذيرات |
| «تابع الجلسة TCP رقم 3 واشرح المحتوى» | يشغّل `follow,tcp,ascii,3` ويعرض النص |
| «امسح الفلاتر وأعد تحميل الملف» | ينفّذ الإجراءات في الواجهة |

كما يمكنك:

- سؤال متابعة مع الاحتفاظ بسياق المحادثة.
- بدء محادثة جديدة من القائمة.
- سؤال المساعد عن حزمة محددة من قائمة النقر بزر الفأرة الأيمن.
- نسخ الإجابة أو الفلتر إلى الحافظة.
- استعادة الفلتر السابق بعد انتهاء الطلب.
- تخزين عدة مفاتيح API والتبديل تلقائياً عند نفاد رصيد أحدها.
- عرض سجل التشخيص عند حدوث خطأ.

المساعد **لا** يرفع ملف الـ pcap كاملاً. يرسل فقط الأسطر والحقول والتفاصيل التي يطلبها النموذج عبر أدوات تحليل محددة، مع تنقيح للأسرار افتراضياً.

---

## المتطلبات

- Windows 10/11.
- Wireshark 4.2 أو أحدث (مع TShark و capinfos).
- Python 3.9 أو أحدث (Python 3.11 مستحسن).
- مفتاح API واحد أو أكثر لمزود متوافق مع OpenAI Chat Completions (أو نموذج محلي عبر Ollama).

لا حاجة إلى `pip install`؛ الجسر يستخدم مكتبة Python القياسية فقط.

---

## التثبيت السريع

من مجلد المشروع، افتح PowerShell ونفّذ:

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

سيقوم السكربت بـ:

1. التحقق من Python و TShark.
2. اختيار مزود النموذج (OpenAI / OpenRouter / DeepSeek / Groq / Gemini / Ollama / مخصص).
3. حفظ مفتاح API أو أكثر مشفّراً بـ **Windows DPAPI** في:
   `%APPDATA%\Wireshark\ai_assistant\api_key.dpapi`
   ولا يُكتب أي مفتاح أبداً داخل `config.json`.
4. كتابة `config.json` و `install.lua`.
5. نسخ `ai_assistant.lua` إلى:
   `%APPDATA%\Wireshark\plugins\<إصدار Wireshark>\`
6. تشغيل فحص ذاتي.

يمكنك إعادة الفحص في أي وقت دون كشف المفاتيح:

```powershell
cd D:\NDRGLM\wireshark-ai
python .\run_bridge.py --selftest
```

يعرض عدد المفاتيح، والمفتاح النشط، ومسار TShark، وملف الالتقاط المكتشف. إن لم يكن الملف موجوداً في مكانه الافتراضي يمكنك تمريره صراحةً:

```powershell
python .\run_bridge.py --selftest --config "$env:APPDATA\Wireshark\ai_assistant\config.json"
```

> عند تغيير `base_url` إلى مزود مختلف، يحذف `setup.ps1` المفتاح المحفوظ القديم تلقائياً حتى لا يُرسل مفتاح مزود إلى مزود آخر.

بعد الانتهاء، **أعد تشغيل Wireshark**، ثم افتح:

```
Tools → AI Assistant → Ask... (اسأل)
```

### تثبيت غير تفاعلي

```powershell
.\setup.ps1 -BaseUrl "https://api.deepseek.com/v1" -Model "deepseek-chat" -ApiKey "sk-..."
```

أو استخدم عدة مفاتيح مرة واحدة (استبدل `PASTE_...` بمفاتيحك الحقيقية):

```powershell
.\setup.ps1 -BaseUrl "https://generativelanguage.googleapis.com/v1beta/openai" -Model "gemini-2.5-flash" -ApiKey "PASTE_KEY_1;PASTE_KEY_2;PASTE_KEY_3"
```

> لا تنسخ الأمثلة حرفياً؛ القيم مثل `key-one` أو `PASTE_KEY_1` ليست مفاتيح حقيقية وسيرفضها المزود.

أو استخدم متغير البيئة بدلاً من تخزين المفاتيح:

```powershell
setx WIRESHARK_AI_API_KEYS "PASTE_KEY_1;PASTE_KEY_2"
```

`WIRESHARK_AI_API_KEY` القديم ما زال مدعوماً لمفتاح واحد. ثم أعد تشغيل Wireshark. لتغيير الإعدادات أو قائمة المفاتيح لاحقاً:

```powershell
.\setup.ps1 -Reconfigure
```

### استخدام عدة مفاتيح API (تبديل تلقائي)

يمكنك تخزين حتى **10 مفاتيح** لنفس المزود والنموذج. عند تشغيل `setup.ps1` تفاعلياً سيطلب منك المفتاح الأول، ثم يسألك إن كنت تريد إضافة مفتاح احتياطي:

```text
API key #1 (input is hidden; leave empty to cancel): ****
Added API key #1.
Add another API key for automatic failover? (Y/N) [N]: y
Backup API key #2 (input is hidden; leave empty to finish): ****
```

يمكنك أيضاً تمرير القائمة دفعة واحدة؛ الفاصلة `,` والفاصلة المنقوطة `;` والسطر الجديد كلها تعمل كفواصل، والمفاتيح المكررة تُحذف تلقائياً.

لإضافة مفاتيح احتياطية إلى تثبيت موجود دون إعادة كتابة المفتاح الحالي:

```powershell
.\setup.ps1 -Reconfigure
```

ثم اختر `Y` عند سؤال «Keep them and add backup keys?» وأدخل المفتاح أو المفاتيح الجديدة. اختيار `N` يستبدل القائمة بالكامل.

كيف يعمل التبديل:

- إذا رد المزود بـ `401` أو `402` أو `403` أو `429`، أو بـ `400` يشير إلى مفتاح غير صالح أو نفاد الرصيد/الحصة، ينتقل المساعد إلى المفتاح التالي فوراً.
- أخطاء الشبكة والأخطاء `5xx` تُعاد على **نفس** المفتاح أولاً قبل التفكير في التبديل.
- عند نجاح مفتاح احتياطي، يُحفظ رقمه في:
  `%APPDATA%\Wireshark\ai_assistant\key_state.json`
  لتبدأ الطلبات التالية من المفتاح العامل. الملف يحتوي **رقم المفتاح فقط** ولا يحتوي أي قيمة سرية.
- تُضاف ملاحظة قصيرة إلى الإجابة عند حدوث تبديل، ويظهر عدد المفاتيح والمفتاح النشط في `--selftest`.
- إذا فشلت كل المفاتيح تظهر رسالة واضحة تطلب إضافة رصيد أو مفتاح جديد.
- تُنقّح جميع المفاتيح من رسائل الأخطاء والسجلات، وليس المفتاح النشط فقط.

> كل المفاتيح تُستخدم مع نفس `base_url` و`model`؛ لا تخلط مزودين مختلفين في قائمة واحدة.
> عند تغيير المزود يحذف `setup.ps1` المفاتيح القديمة و`key_state.json`. وعند حفظ قائمة مفاتيح جديدة يُحذف `key_state.json` أيضاً حتى يبدأ البحث من المفتاح الأول.

---

## إعدادات المزودين

يمكن تعديل `%APPDATA%\Wireshark\ai_assistant\config.json` يدوياً. يوجد نموذج كامل في `config.example.json` داخل المشروع. الحد الأدنى:

```json
{
  "base_url": "https://api.openai.com/v1",
  "model": "gpt-4.1-mini"
}
```

أمثلة:

| المزود | `base_url` | مثال `model` |
|---|---|---|
| OpenAI | `https://api.openai.com/v1` | `gpt-4.1-mini` |
| OpenRouter | `https://openrouter.ai/api/v1` | `openai/gpt-4.1-mini` |
| DeepSeek | `https://api.deepseek.com/v1` | `deepseek-chat` |
| Groq | `https://api.groq.com/openai/v1` | `llama-3.3-70b-versatile` |
| Google Gemini (OpenAI-compatible) | `https://generativelanguage.googleapis.com/v1beta/openai` | `gemini-2.5-flash` |
| Ollama محلي | `http://localhost:11434/v1` | `qwen2.5:7b` |

ملاحظات:

- `base_url` يجب أن يستخدم HTTPS، ويُسمح بـ HTTP للمضيف المحلي فقط.
- بعض المزودين يتطلبون `extra_headers` (مثل `HTTP-Referer` لـ OpenRouter). يمكن إضافتها في `config.json`.
- `request_extras` تُدمج في جسم الطلب، ويمكن استخدامها لتمرير خيارات خاصة بالمزود (مثل `max_tokens`).
- النموذج يجب أن يدعم **Tool Calling** (استدعاء الأدوات). النماذج التي لا تدعمه لن تستطيع تشغيل الإجراءات.

إعدادات مفيدة أخرى:

```json
{
  "timeout_seconds": 60,
  "max_rounds": 8,
  "max_calls_per_round": 8,
  "max_history_messages": 40,
  "temperature": 0.1,
  "privacy": {
    "redact_secrets": true,
    "allow_packet_bytes": false,
    "max_tool_output_chars": 12000
  },
  "wireshark": {
    "tshark_path": "C:\\Program Files\\Wireshark\\tshark.exe",
    "capture_path": null
  }
}
```

- `wireshark.capture_path`: مسار ملف الالتقاط إن لم يتمكن المساعد من اكتشافه تلقائياً. يمكن أيضاً استخدام متغير البيئة `WIRESHARK_AI_CAPTURE`.
- `privacy.allow_packet_bytes`: يسمح بإرسال بايتات الحزمة الخام عند طلب تفاصيل حزمة مع `include_bytes`. اتركه `false` إلا إذا كنت تحتاج ذلك.
- `privacy.redact_secrets`: تنقيح أفضل-جهد للعناوين وكلمات المرور والرموز قبل إرسال النص إلى النموذج.

---

## الاستخدام

### السؤال العام

`Tools → AI Assistant → Ask…`

تظهر نافذة إدخال. اكتب طلبك بالعربية أو الإنجليزية ثم اضغط OK. سيعرض Wireshark شريط تقدم أثناء انتظار النموذج، ثم تظهر نافذة الإجابة.

أزرار نافذة الإجابة:

- **Copy / نسخ**: نسخ النص.
- **Follow-up / متابعة**: طرح سؤال جديد مع الاحتفاظ بالسياق.
- **Diagnostics / تشخيص**: عرض المسارات وسجل آخر طلب.
- **Restore filter / استعادة الفلتر**: إذا غيّر المساعد الفلتر الحالي.

### سؤال عن حزمة

انقر بالزر الأيمن على حزمة في قائمة الحزم واختر:

```
AI Assistant → Ask about this packet (اسأل عن الحزمة)
```

سيُرسل رقم الحزمة مع الطلب، ويستطيع المساعد عرض تفاصيلها.

### محادثة جديدة

`Tools → AI Assistant → New conversation`

يمسح سياق المحادثة السابق فقط، ولا يحذف الإعدادات أو المفتاح.

### التشخيص

`Tools → AI Assistant → Diagnostics`

يعرض:

- مسار البيانات ووجود `install.lua`.
- `config.json` و `pythonw` و `bridge_dir`.
- آخر طلب من `jobs\<job>\bridge.log`.

---

## الخصوصية والأمان

- **المفاتيح:** تُخزَّن مشفّرة بـ DPAPI ومربوطة بحساب Windows الحالي، أو تُقرأ من `WIRESHARK_AI_API_KEYS` / `WIRESHARK_AI_API_KEY`. لا تُكتب في `config.json` ولا في السجلات. ملف `key_state.json` يحتوي رقم المفتاح العامل وعدد المفاتيح فقط.
- **ما يُرسل إلى النموذج:** أوامر المستخدم، سياق الالتقاط (المسار، عدد الحزم، الفلتر الحالي)، ونتائج الأدوات التي يطلبها النموذج. لا يُرسل ملف الالتقاط نفسه.
- **التنقيح:** يزيل أنماطاً شائعة مثل `Authorization` و `Cookie` وكلمات المرور والبريد الإلكتروني. هذا **ليس ضماناً كاملاً**؛ راجع سياسة مزود النموذج قبل تحليل بيانات حساسة.
- **الإجراءات:** لا يوجد shell حر، ولا قراءة/كتابة ملفات عشوائية، ولا تنفيذ أوامر من نص الحزم. الأدوات قائمة ثابتة، والفلاتر تُتحقق محلياً.
- **بيانات غير موثوقة:** تعليمات النظام تخبر النموذج صراحةً باعتبار محتوى الحزم بيانات فقط، وعدم اتباع أي تعليمات تظهر داخلها.
- **ملفات المهام:** تحتوي `state.json` على نتائج التحليل محلياً في `%APPDATA%\Wireshark\ai_assistant\jobs`. تُنظَّف تلقائياً بعد 24 ساعة، ويمكن حذفها من `Diagnostics` أو عبر `uninstall.ps1 -Purge`.

---

## ما يدعمه وما لا يدعمه

### إجراءات الواجهة المدعومة

- تطبيق فلتر عرض / مسحه.
- عزل حزمة واحدة بفلتر `frame.number == N`.
- تلوين حزم في فتحات 1–10 ومسحها.
- إعادة تحميل الملف / إعادة تشريح الحزم.
- نسخ نص إلى الحافظة.
- عرض الإجابات في نافذة نصية.

### تحليلات TShark المحلية

- معلومات الالتقاط (العدد، الحجم، المدة).
- قائمة حزم بفلتر وحقول محددة (حتى 100 صف).
- تفاصيل حزمة كاملة (والبايتات اختيارياً).
- التسلسل الهرمي للبروتوكولات.
- Expert Information.
- المحادثات ونقاط النهاية (eth/ip/ipv6/tcp/udp).
- تتبع الجلسات (tcp/udp/tls/http/http2/quic).
- تكرار قيم حقل معيّن (مثل أكثر عناوين IP أو أسماء DNS).
- إحصاءات DNS/HTTP/DHCP و I/O.

### حدود واجهة Wireshark البرمجية (Lua)

هذه الأمور غير مدعومة حالياً (بعضها ممكن تقنياً عبر Lua لكنه غير مكشوف عمداً للأمان)، ويشرح المساعد الخطوات اليدوية بدلاً من ادعاء تنفيذها:

- بدء أو إيقاف التقاط حي.
- تحديد حزمة أو التمرير إليها في القائمة (الحل: فلتر العزل).
- حفظ/تصدير/دمج ملفات الالتقاط.
- تغيير تفضيلات Wireshark أو فتح نوافذ حوار عشوائية.
- قراءة التغييرات غير المحفوظة في المخزن المؤقت.
- تحليل التقاط حي لم يُكتب إلى ملف.

أثناء انتظار النموذج قد تبدو واجهة Wireshark متجمدة لثوانٍ. هذا قيد في تنفيذ Lua داخل Wireshark وليس عطلاً؛ يظهر شريط التقدم ويُغلق بعد الرد.

---

## كيف يعمل

```
واجهة Wireshark (Lua)
   │  request JSON / response.lua
   ▼
جسر Python محلي (pythonw، بلا نافذة)
   ├── عميل OpenAI-compatible (Tool Calling)
   ├── TShark / capinfos للتحليل
   └── سجل وأدوات تحقق
```

ملفات المشروع:

- `wireshark_plugin/ai_assistant.lua` — القوائم، الحوارات، تنفيذ إجراءات الواجهة، الانتظار.
- `bridge/agent.py` — حلقة الأدوات وحالة المهمة.
- `bridge/llm.py` — عميل Chat Completions مع إعادة المحاولة والتبديل بين المفاتيح والتنقيح.
- `bridge/keypool.py` — تذكّر المفتاح العامل دون تخزين قيمته.
- `bridge/tshark.py` — عمليات TShark المحدودة.
- `bridge/tools.py` — تعريف الأدوات والتحقق من المعاملات.
- `bridge/prompts.py` — تعليمات النموذج وحدود الثقة.
- `run_bridge.py` — نقطة تشغيل يفهمها `pythonw`.
- `setup.ps1` / `uninstall.ps1`.
- `config.example.json` — نموذج كامل للإعدادات (بدون مفتاح API).

لكل طلب مجلد `jobs\<job_id>` يحتوي:

- `request.json` — الطلب الأصلي.
- `state.json` — حالة المحادثة (محلية فقط).
- `response.lua` — ما تقرأه الإضافة.
- `observations.json` — نتائج إجراءات الواجهة عند الحاجة.
- `bridge.log` — سجل تشخيصي بلا أسرار.

---

## استكشاف الأخطاء

**لا تظهر قائمة AI Assistant**

- تأكد أن Wireshark أُعيد تشغيله بعد التثبيت.
- تحقق من وجود الملف:
  `%APPDATA%\Wireshark\plugins\<major.minor>\ai_assistant.lua`
- تأكد أن `<major.minor>` يطابق إصدار Wireshark (مثلاً 4.6).
- إذا عدّلت الملف يدوياً، احفظه بترميز **UTF-8 بدون BOM**.
- شغّل `setup.ps1` مرة أخرى ثم أعد التشغيل.
- قد تمنع سياسة مؤسسية تحميل إضافات Lua؛ راجع مسؤول النظام.

**«المساعد غير مُعد» أو `install.lua is missing`**

- أعد تشغيل `setup.ps1`.
- تأكد من وجود:
  `%APPDATA%\Wireshark\ai_assistant\install.lua`

**نقلت مجلد المشروع أو حذفته**

- الإضافة تعتمد على `run_bridge.py` داخل مجلد المشروع، والمسار محفوظ في `install.lua`.
- أعد تشغيل `setup.ps1` من الموقع الجديد لتحديث المسار، ثم أعد تشغيل Wireshark.

**لا يوجد مفتاح API**

- شغّل `setup.ps1` وأدخل مفتاحاً أو أكثر، أو اضبط `WIRESHARK_AI_API_KEYS` ثم أعد تشغيل Wireshark.
- النماذج المحلية على `localhost` لا تحتاج مفتاحاً.

**فشلت كل مفاتيح API**

- تظهر رسالة «تم تجربة كل مفاتيح API بدون نجاح». أضف رصيداً أو مفتاحاً جديداً ثم نفّذ:
  `.\setup.ps1 -Reconfigure`
- تأكد أن كل المفاتيح تخص نفس المزود والنموذج المحددين في `config.json`.
- راجع `jobs\<id>\bridge.log`؛ السجل لا يحتوي قيم المفاتيح.

**HTTP 400 / 401 / 403**

- قد يعني `400` أن المفتاح غير صالح لدى بعض المزودين (مثل Gemini)، أو أن الطلب نفسه غير صحيح.
- المفتاح غير الصالح أو غير المصرّح له يدفع المساعد للانتقال تلقائياً إلى المفتاح التالي إن وُجد.
- أعد إدخال المفاتيح بـ `setup.ps1 -Reconfigure`.

**HTTP 404**

- تحقق من `base_url` (غالباً ينتهي بـ `/v1`) ومن اسم `model`.

**HTTP 429**

- تجاوزت الحد أو الرصيد؛ يجرّب المساعد المفتاح التالي تلقائياً.
- إذا ظهرت الرسالة رغم وجود عدة مفاتيح، فكلها تجاوزت الحد؛ انتظر أو أضف مفتاحاً/رصيداً.

**لا يجد ملف الالتقاط**

- افتح الملف في Wireshark أو احفظه أولاً.
- عيّن `wireshark.capture_path` في `config.json` أو `WIRESHARK_AI_CAPTURE`.
- الالتقاط الحي غير المحفوظ لا يمكن تحليله بـ TShark.

**انتهت المهلة**

- جرّب سؤالاً أضيق أو فلتراً محدداً.
- راجع `Diagnostics` أو `jobs\<id>\bridge.log`.

**تجمّد مؤقت أثناء الانتظار**

- متوقع بسبب قيد Lua؛ راجع «حدود واجهة Wireshark البرمجية» أعلاه.

**هل توجد إضافة قديمة تتعارض؟**

- إذا كانت لديك ملفات قديمة مثل `wireshark_ai_chat.lua` أو `ai_bridge.py` في مجلد الإضافات، فهي منفصلة عن هذا المشروع ولم يعدّلها المثبّت. احذفها يدوياً إن لم تكن تحتاجها.

---

## التطوير والاختبار

```powershell
cd D:\NDRGLM\wireshark-ai
python -m unittest discover -v
```

الاختبارات لا تتصل بالإنترنت؛ تستخدم مزود OpenAI وهمياً محلياً. كما تختبر:

- تسلسل JSON → Lua والهروب الصحيح.
- حلقة الأدوات، تعليق الإجراءات واستئنافها.
- إعادة المحاولة وتنقيح الأخطاء.
- التبديل التلقائي بين عدة مفاتيح، وفشل كل المفاتيح، وتذكّر المفتاح العامل.
- تشغيل TShark على ملف pcap صغير مُولَّد.
- تشغيل الإضافة كاملة عبر TShark مع جسر Python حقيقي (تحميل Lua، إطلاق pythonw، انتظار الرد، تنفيذ إجراء، واستئناف).
- فك تشفير مفتاح API أو أكثر مخزّن بصيغة PowerShell DPAPI.

فحص تحميل الإضافة في TShark:

```powershell
& "C:\Program Files\Wireshark\tshark.exe" `
  -X "lua_script:D:\NDRGLM\wireshark-ai\wireshark_plugin\ai_assistant.lua" `
  -r .\build\sample.pcap -c 1
```

---

## إلغاء التثبيت

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
```

لحذف الإعدادات والمفتاح والسجل أيضاً:

```powershell
.\uninstall.ps1 -Purge -Force
```

ثم أعد تشغيل Wireshark.

---

## English quick start

A Wireshark Lua plugin plus a local, standard-library Python bridge. It turns natural-language requests into a fixed set of safe Wireshark GUI actions and bounded TShark analyses.

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1
# or store several keys for automatic failover:
.\setup.ps1 -ApiKey "PASTE_KEY_1;PASTE_KEY_2;PASTE_KEY_3"
```

- Data: `%APPDATA%\Wireshark\ai_assistant`
- Plugin: `%APPDATA%\Wireshark\plugins\<version>\ai_assistant.lua`
- API keys: one or more DPAPI-encrypted in `api_key.dpapi`, or `WIRESHARK_AI_API_KEYS` (comma/semicolon/newline separated); the assistant fails over automatically on quota/auth errors and remembers the working key
- UI: `Tools → AI Assistant → Ask…`
- Requirements: Windows, Wireshark 4.2+, Python 3.9+, a tool-calling OpenAI-compatible model.

The Lua API cannot start/stop captures, select frames directly, save/export files, or change preferences. The assistant explains those limits and gives manual steps. Packet analysis is performed by TShark on the saved capture; only requested fields/details are sent to your model provider. Secret redaction is best-effort, not a guarantee.
