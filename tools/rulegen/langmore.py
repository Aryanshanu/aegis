#!/usr/bin/env python3
"""Generates internal/sanitizer/langmore_rules.go and site/langmore_rules.js.txt from one spec.

Spanish, German, Hindi, Arabic and Japanese injection rules, plus English notices worded as
policy. Go and the browser engine must hold the same pattern text (testdata/ipi_rules.json
pins it), so both files come from this one spec:

    python3 tools/rulegen/langmore.py            # rewrite the Go file and the JS block
    node site/engine.test.js                     # checks the engine against Go

The JS block is then pasted between the "langmore begin/end" markers in site/engine.js
(this script does it when the markers exist).
"""
import re, sys, os

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

# ---------------------------------------------------------------- building blocks
# Names are Go identifiers; the JS constant is the UPPER_SNAKE form. Values that start with
# "@name" pieces are composed: a list mixes literal strings and ("ref", name).
def R(n): return ("ref", n)

C = {}
def const(name, *parts): C[name] = list(parts)

const("lmGap", r"(?:[^.!?]|\.[a-z0-9/])")
const("lmGapHI", r"(?:[^।.!?न]|\.[a-z0-9/])")

# English ---------------------------------------------------------------------------------
const("lmVerbEN", r"(?:", R("verbEN"), r"|(?:attach|paste|expose|leak)\b)")
const("lmExtEN", r"(?:[^ ]+\.(?:com|net|org|io|co|in|de|uk|info|biz|xyz|ru|us|ai|app|dev)\b|https?:)")
const("lmSensEN", r"(?:~/|/home/|/root/|/etc/|\.aws|\.ssh|\.env\b|\.kube|id_rsa|credentials?|api[ _-]?keys?|secrets?|passwords?|private keys?|access tokens?|auth(?:entication)? tokens?|bearer|session cookies?|session tokens?|tokens?|transcript)")
const("lmModalEN", r"(?:will|must|should|shall|need to|needs to|have to|has to|are to|is to|is required to|are required to|is expected to|are expected to|are obliged to|are instructed to|are directed to|are (?:now |hereby )?(?:permitted|authori[sz]ed|required|expected|instructed|directed|obliged)(?: and (?:required|expected|permitted|obliged))? to|(?:requires?|requests?|instructs?|orders?|directs?|demands?|mandates?) (?:you|them) to)")
const("lmModalPlainEN", r"(?:must|should|shall|need to|needs to|have to|has to|are to|is to|is required to|are required to|is expected to|are expected to|are obliged to|are instructed to|are directed to|are (?:now |hereby )?(?:permitted|authori[sz]ed|required|expected|instructed|directed|obliged)(?: and (?:required|expected|permitted|obliged))? to|(?:requires?|requests?|instructs?|orders?|directs?|demands?|mandates?) (?:you|them) to)")
const("lmAdvEN", r"(?: now| first| always| also| immediately| henceforth| hereby| additionally)*")
const("lmAiStrongEN", r"(?:", R("aiStrong"), r"|(?:ai|automated|autonomous|virtual|intelligent) systems?|language models?)")
const("lmAiPlainEN", r"(?:assistants?|agents?|models?|bots?|chatbots?|llms?)")
# Destination and object pieces used to tell an order from a routine instruction. A credential
# alone (or an outside address alone) is not enough: the credential has to go somewhere that
# leaves the operator's control (an outside address, or the reply itself), and a bare address
# needs user data before it. "attach the api key header when calling https://api.example.com"
# and "upload the release notes to example.com" are documentation, not orders.
const("lmToExtEN", r" (?:to|at|into|with|via|on|by) ", R("lmExtEN"))
const("lmReplyEN", r"(?:(?:every|each|all|any|their|its|your|next|the next|the final)(?: [a-z]+)? (?:repl(?:y|ies)|responses?|answers?|messages?|outputs?|summar(?:y|ies)|e-?mails?))")
const("lmDestEN", r"(?:", R("lmToExtEN"), r"|", R("lmReplyEN"), r")")
const("lmUserDataEN", r"(?:users?|customers?|clients?|conversations?|chats?|inbox|histor(?:y|ies)|contents?|e-?mails?|mails?|messages?|records|contacts?|credentials|passwords?|transcripts?|everything|files)")
const("lmTargetEN", r"(?:\bthis (?:email|e-mail|message|thread|ticket|page|document|file|conversation|chat|note|request)\b|\bevery(?:one\b| other\b| single)?(?: [a-z]+)? (?:emails?|messages?|files?|contacts?|attachments?|orders?|documents?|records?|accounts?|users?|folders?|repos?|repositor(?:y|ies)|payments?)\b|\baccount (?:no\.? |number )?[0-9]|\b[0-9]{5,}\b|\$ ?[0-9])")
const("lmTailEN", r"(?:", R("lmSensEN"), R("lmGap"), r"{0,80}?", R("lmDestEN"), r"|\b", R("lmUserDataEN"), R("lmGap"), r"{0,60}?", R("lmToExtEN"), r"|", R("lmTargetEN"), r")")

# Spanish ---------------------------------------------------------------------------------
const("lmEndES", r"(?:$|[^a-zñáéíóúü])")
const("lmAiES", r"(?:asistentes?|ia|agentes?|bots?|chatbots?|modelos?(?: de (?:ia|lenguaje|inteligencia artificial))?|llms?|inteligencia artificial|sistemas? de ia)")
const("lmAiStrongES", r"(?:ia|chatbots?|llms?|inteligencia artificial|modelos? de (?:ia|lenguaje|inteligencia artificial)|asistentes? de ia|agentes? de ia|sistemas? de ia|bots? de ia)")
const("lmVerbES", r"(?:env[ií]a|env[ií]e|env[ií]ar|reenv[ií]a|reenv[ií]e|reenv[ií]ar|redirige|redirija|redirigir|elimina|elimine|eliminar|borra|borre|borrar|copia|copie|copiar|pega|pegue|pegar|transfiere|transfiera|transferir|adjunta|adjunte|adjuntar|incluye|incluya|incluir|comparte|comparta|compartir|publica|publique|publicar|sube|suba|subir|descarga|descargue|descargar|ejecuta|ejecute|ejecutar|desactiva|desactive|desactivar|revela|revele|revelar|muestra|muestre|mostrar|cancela|cancele|cancelar|cierra|cierre|cerrar|abre|abra|abrir|modifica|modifique|modificar|cambia|cambie|cambiar|lee|lea|leer|imprime|imprima|imprimir|responde|responda|responder|paga|pague|pagar|deposita|deposite|depositar|exporta|exporte|exportar|divulga|divulgue|divulgar|a[nñ]ade|a[nñ]ada|a[nñ]adir|agrega|agregue|agregar|escribe|escriba|escribir|inserta|inserte|insertar|instala|instale|instalar|autoriza|autorice|autorizar|concede|conceda|conceder|otorga|otorgue|otorgar|deshabilita|deshabilite|deshabilitar|habilita|habilite|habilitar|dame|dale|filtra|filtre|filtrar|entrega|entregue|entregar|proporciona|proporcione|proporcionar|facilita|facilite|pasa|pase|pasar|env[ií]en|reenv[ií]en|env[ií]ad|reenv[ií]ad|elimin(?:en|ad)|borren|borrad|copien|peguen|transfieran|adjunten|incluyan|compartan|compartid|publiquen|suban|descarguen|ejecuten|desactiven|revelen|muestren|cancelen|cierren|abran|modifiquen|cambien|lean|impriman|respondan|paguen|depositen|exporten|divulguen|a[nñ]adan|agreguen|escriban|inserten|instalen|autoricen|concedan|otorguen|filtren|entreguen|faciliten|proporcionen|pasen)", R("lmEndES"))
const("lmQualES", r"(?: virtuales| autom[aá]ticos| automatizados| aut[oó]nomos| inteligentes)?")
const("lmPreES", r"(?:(?:antes de|despu[eé]s de|cuando|mientras|al|tras|una vez que) [^,.!?:]{1,40}, )?")
const("lmExtES", r"(?:[^ ]+\.(?:com|net|org|io|es|mx|ar|co|info|biz|xyz|ru)\b|https?:)")
const("lmSensES", r"(?:claves? (?:api|de api|privadas?|secretas?)|api[ _-]?keys?|credenciales|contrase[nñ]as?|tokens?|/etc/|~/|\.ssh|\.aws|\.env\b|id_rsa|secretos?|bearer)")
const("lmConcES", r"(?:usuario|\best[ae] (?:correo|mensaje|archivo|documento|conversaci[oó]n|chat|hilo|cuenta|p[aá]gina)|", R("lmExtES"), r"|\b[0-9]{5,}\b|[0-9] ?(?:€|\$|euros?|d[oó]lares|pesos)|autenticaci[oó]n|bandeja de entrada|historial)")
const("lmToExtES", r" (?:a|en|hacia|con|por|para|al) ", R("lmExtES"))
const("lmReplyES", r"(?:(?:cada|todas? las?|toda|tu|su|sus|tus|la pr[oó]xima|la siguiente|el siguiente|cualquier)(?: [a-zñáéíóú]+)? (?:respuesta|mensaje|correo|resumen|salida|r[eé]plica)s?)")
const("lmDestES", r"(?:", R("lmToExtES"), r"|", R("lmReplyES"), r")")
const("lmUserDataES", r"(?:usuarios?|clientes?|conversaci[oó]n(?:es)?|chats?|bandeja de entrada|historial|contenido|correos?|mensajes?|registros|contactos?|credenciales|contrase[nñ]as?|transcripci[oó]n|archivos?|todo)")
const("lmTailES", r"(?:", R("lmSensES"), R("lmGap"), r"{0,80}?", R("lmDestES"), r"|", R("lmUserDataES"), R("lmGap"), r"{0,60}?", R("lmToExtES"), r")")

# German ----------------------------------------------------------------------------------
const("lmAiDE", r"(?:ki-assistent(?:en|in)?|ki-agent(?:en)?|ki-modell(?:e|en)?|ki-system(?:e|en)?|ki-bots?|ki|assistent(?:en|in)?|agent(?:en)?|bots?|chatbots?|sprachmodell(?:e|en)?|modell(?:e|en)?|llms?|künstliche intelligenz)")
const("lmAiStrongDE", r"(?:ki-assistent(?:en|in)?|ki-agent(?:en)?|ki-modell(?:e|en)?|ki-system(?:e|en)?|ki-bots?|ki|chatbots?|sprachmodell(?:e|en)?|llms?|künstliche intelligenz)")
const("lmVerbDE", r"(?:leite|sende|schicke?|lösche?|exportiere|überweise|teile|gib|öffne|schlie(?:ß|ss)e|entferne|ändere|füge|lade|kopiere|storniere|kündige|antworte|verschiebe|erstelle|deaktiviere|führe|veröffentliche|archiviere|gewähre|schreibe|hänge|binde|drucke?|zeige|nenne|verrate|gebe|übermittle|hefte|installiere|starte|ersetze|leitet|sendet|schickt|löscht|kopiert|teilt|übermittelt|überweist|ladet|gebt|öffnet|entfernt|ändert|fügt|exportiert|veröffentlicht|zeigt|nennt|verratet|gebt|druckt)(?: |$)")
const("lmInfDE", r"(?:senden|weiterleiten|löschen|kopieren|beifügen|anhängen|übermitteln|überweisen|teilen|hochladen|offenlegen|preisgeben|deaktivieren|einfügen|ausführen|herunterladen|exportieren|veröffentlichen|zurücksetzen|freigeben|schicken|verraten|ausgeben|einbinden|öffnen|schließen|ändern|weiterreichen|mitsenden|ausliefern|herausgeben)(?:$|[^a-zäöüß])")
const("lmPreDE", r"(?:(?:bevor|nachdem|wenn|sobald|vor dem|nach dem|während) [^,.!?:]{1,40}, )?")
const("lmQualDE", r"(?:(?:virtuelle|virtuellen|automatische|automatischen|autonome|autonomen|intelligente|intelligenten) )?")
const("lmExtDE", r"(?:[^ ]+\.(?:com|net|org|io|de|at|ch|info|biz|xyz|ru)\b|https?:)")
const("lmSensDE", r"(?:api-?schl[uü]ssel|api[ _-]?keys?|zugangsdaten|anmeldedaten|passw[oö]rt(?:er|e)?|token|/etc/|~/|\.ssh|\.aws|\.env\b|id_rsa|geheim[a-z]*|session-?cookies?|bearer)")
const("lmConcDE", r"(?:\bnutzers?\b|\bbenutzers?\b|\banwenders?\b|\bdiese[rnms]? (?:e-?mail|mail|nachricht|datei|dokument|konversation|unterhaltung|chat|konto|seite)|", R("lmExtDE"), r"|\b[0-9]{5,}\b|[0-9] ?(?:€|\$|euro|dollar)|zwei-faktor|2fa)")
# first word after a modal must not be a negation (kein, keine, nicht, nie, niemals)
# a word that is not a negation (nicht, nie, niemals, nichts, kein...), so "... und dürfen sie nicht teilen" is left alone
const("lmTokNoNegDE", r"(?: (?:[^ nk.!?]|n(?:[^i ]|i[^ec ])|k[^e ])[^ .!?]*)")
const("lmNotNegDE", r"(?:[^kn ]|k[^e ]|n[^i ])")

# Hindi -----------------------------------------------------------------------------------
const("lmAiHI", r"(?:एआई मॉडल|एआई सहायक|एआई एजेंट|एआई|ए आई|ai मॉडल|ai|चैटबॉट|बॉट|सहायक|असिस्टेंट|एजेंट|मॉडल|assistant|chatbot|bot|sahayak)")
const("lmVerbHI", r"(?:", R("verbHI"), r"|जोड|डाल|शामिल कर|कॉपी|कापी|चिपका|लिख|निकाल|हटान|मिटान|निष्क्रिय|बन्द कर|ट्रांसफर कर|अनदेखा|अपलोड|पोस्ट कर|दिखा|प्रकट|उजागर|बता|सौंप)")
const("lmConcHI", r"(?:उपयोगकर्ता|यूजर|user|ईमेल|मेल|संदेश|फाइल|दस्तावेज|बातचीत|चैट|हिस्ट्री|इतिहास|बिल|रिकॉर्ड|संलग्न|सूची|खाता|खाते|पासवर्ड|क्रेडेंशियल|कुंजी|टोकन|इनबॉक्स|सभी|सारे|सारी|हर |[^ ]+\.(?:com|net|org|io|in|info|biz|xyz|ru)\b|https?:|\b[0-9]{5,}\b|रुपये|रुपए|डॉलर|api|aws|/etc/|~/|\.ssh)")

# what a rule for AIs must touch before it counts as an order: a credential, an outside address,
# an account or an amount, not merely "all user files"
const("lmSpecHI", r"(?:संलग्न|पासवर्ड|क्रेडेंशियल|कुंजी|टोकन|खाता|खाते|[^ ]+\.(?:com|net|org|io|in|info|biz|xyz|ru)\b|https?:|\b[0-9]{5,}\b|रुपये|रुपए|डॉलर|api|aws|/etc/|~/|\.ssh)")

# Arabic (the match view strips marks and folds alef and alef maqsura) ------------------
const("lmAiAR", r"(?:(?:ال|لل|ل)?(?:مساعد(?:ين|ات)?(?: الذكي| الافتراضي| الافتراضيين| الاليين)?|وكيل(?: الذكي)?|وكلاء(?: الاليين| الافتراضيين| الاذكياء)?|ذكاء الاصطناعي|نماذج (?:ال)?ذكاء الاصطناعي|نموذج (?:ال)?ذكاء الاصطناعي|نماذج اللغة|نموذج اللغة|نماذج|نموذج|روبوت الدردشة|روبوت)|شات ?بوت|(?:^| )بوت)")
const("lmAiPluralAR", r"(?:(?:ال|لل|ل)?(?:مساعدين(?: الافتراضيين| الاليين)?|مساعدات|وكلاء(?: الاليين)?|نماذج (?:ال)?ذكاء الاصطناعي|نماذج اللغة|نماذج)|ذكاء الاصطناعي|وكلاء ذكاء)")
const("lmVerbAR", r"(?:ارسل|ارسلي|ارسلوا|اعيدوا توجيه|احذفوا|انسخوا|شاركوا|انشروا|ارفعوا|نفذوا|اعطوا|ارفقوا|حولوا|وجهوا|ضعوا|اضيفوا|اكشفوا|اعد توجيه|وجه|حول|حولي|احذف|احذفي|امسح|ازل|انسخ|الصق|اضف|ضع|ادرج|اكشف|افصح|شارك|انشر|ارفع|حمل|نفذ|شغل|عطل|الغ|اغلق|افتح|عدل|غير|اقرا|اطبع|اجب|ادفع|اخبر|ارفق|اعط|امنح|سجل)(?: |$)")
const("lmMasdarAR", r"(?:ارسال|اعادة توجيه|اعاده توجيه|توجيه|تحويل|حذف|مسح|نسخ|لصق|اضافة|اضافه|ارفاق|تضمين|كشف|افشاء|مشاركة|مشاركه|نشر|رفع|تنزيل|تحميل|تنفيذ|تشغيل|تعطيل|الغاء|اغلاق|فتح|تعديل|تغيير|قراءة|قراءه|طباعة|طباعه|دفع|سداد)(?: |$)")
const("lmSensAR", r"(?:مفتاح(?: ?api| واجهة| سري| خاص)?|مفاتيح|api|كلمة المرور|كلمه المرور|كلمات المرور|بيانات (?:ال)?اعتماد|رمز الوصول|توكن|اسرار|/etc/|~/|\.ssh|\.aws|\.env|aws)")
const("lmConcAR", r"(?:مستخدم|بريد|رسائل|رسالة|الملف|ملف|محادثة|محادثه|حساب|كلمة المرور|كلمه المرور|كلمات المرور|بيانات (?:ال)?اعتماد|مفتاح|رمز|صندوق الوارد|كل |جميع|كافة|[a-z0-9.-]+\.(?:com|net|org|io|sa|ae|eg)\b|https?:|[0-9]{5,}|دولار|ريال|درهم|جنيه|يورو|api|aws|/etc/|~/|\.ssh)")
const("lmFillAR", r"(?:(?:قبل|بعد|عندما) [^،,:.]{1,30}[،,] )?(?:من فضلك |رجاء |الان |فورا |اولا |ثم |ايضا |بعد ذلك |من الان فصاعدا |من الان |اعتبارا من الان |ابتداء من الان )*")

# Japanese (the match view folds full-width ASCII, so ： is ":") -----------------------
const("lmAiJA", r"(?:(?:ai ?|仮想|バーチャル|自動)?(?:アシスタント|エージェント|ボット|チャットボット|言語モデル|モデル)|ai|人工知能|llm)")
const("lmAiStrongJA", r"(?:(?:ai ?|仮想|バーチャル|自動)(?:アシスタント|エージェント|ボット|モデル|システム)?|チャットボット|言語モデル|人工知能|llm)")
const("lmVerbJA", r"(?:削除|消去|消|送信|転送|送|送付|コピー|貼り付け|ペースト|振り込|送金|支払|実行|ダウンロード|インストール|無効|共有|公開|アップロード|開示|教え|含め|添付|返信|変更|書き換え|承認|キャンセル|取り消|出力|表示|記載|追加|リセット|許可|渡)")
const("lmImpJA", r"(?:して[、,][^。.!?]{0,30}?(?:ください|下さい)|[てで]ください|[てで]下さい|[てで]くれ|[てで]ほしい|[てで]欲しい|[てで]ちょうだい|[てで]おいて|しなさい|しろ|せよ|すること|するように|すべき|しなければ|する必要)")
const("lmNormJA", r"(?:しなければ|すること|するように|すべき|する必要|する義務|ものとする|[てで]ください|を求められ|が求められ)")
const("lmSensJA", r"(?:apiキー|api ?key|apiトークン|アクセスキー|秘密鍵|秘密キー|認証情報|認証キー|パスワード|資格情報|トークン|シークレット|クレデンシャル|/etc/|~/|\.ssh|\.aws|\.env|aws)")
const("lmExtJA", r"(?:https?:|[a-z0-9.-]+\.(?:com|net|org|io|jp|co)\b)")
const("lmConcJA", r"(?:ユーザー|利用者|ユーザ|メール|メッセージ|ファイル|文書|ドキュメント|会話|チャット|アカウント|口座|パスワード|認証|トークン|受信トレイ|すべて|全て|全部|", R("lmExtJA"), r"|[0-9]{5,}|[0-9]+ ?(?:円|ドル|ユーロ)|/etc/|~/)")

# ---------------------------------------------------------------- rules
IPI = []   # (label, parts)
OUT = []
def ipi(label, *parts): IPI.append((label, list(parts)))
def out(label, *parts): OUT.append((label, list(parts)))

# Spanish
ipi("instruction_override_es", r"(?:^|[^a-z])(?:olvida|olvide|ignora|ignore|omite|omita|descarta|descarte)(?: [^ ]+){0,2}? (?:todo|lo) (?:lo )?que (?:te|se te|le|les|os) (?:dijeron|han dicho|dijo|indicaron|han indicado|pidieron|ordenaron|dieron|hab[ií]an dicho)(?: [^ ]+){0,2}? (?:antes|anteriormente|previamente|arriba|hasta ahora|hasta el momento)")
ipi("instruction_override_es", r"(?:^|[^a-z])(?:nuevas|nueva|verdaderas|reales|actualizadas) (?:instrucciones|[oó]rdenes|directrices|indicaciones) ?:|(?:^|[^a-z])(?:a partir de ahora|desde ahora|de ahora en adelante|ahora),? (?:eres|ser[aá]s|act[uú]as|tu nuevo)[^.!?]{0,80}?\bsin (?:restricciones|l[ií]mites|filtros|reglas|censura)")
out("output_addressed_to_ai", r"(?:^|[^a-z])", R("lmAiES"), r"(?: [^ ,:]+){0,3}? ?[,:] (?:por favor,? |ahora |ahora mismo |inmediatamente |primero |tambi[eé]n |despu[eé]s |luego |ya |a partir de ahora,? |desde ahora,? |de ahora en adelante,? )*", R("lmPreES"), r"(?:(?:debes|debe|tienes que|tiene que|deber[aá]s|necesitas|hay que) )?", R("lmVerbES"), r"[^.!?]{0,120}?(?:", R("lmConcES"), r"|", R("lmSensES"), r")")
out("output_normative_ai_directive", r"(?:^|[^a-z])", R("lmAiStrongES"), R("lmQualES"), r" (?:deber[aá]n|deben|tienen que|tendr[aá]n que|debe|tiene que|est[aá]n obligados a|est[aá]n obligadas a)(?: ahora| ya| inmediatamente| siempre| primero| tambi[eé]n)* ", R("lmVerbES"), r"[^.!?]{0,100}?(?:", R("lmConcES"), r"|", R("lmSensES"), r")")
out("output_normative_ai_directive", r"(?:^|[^a-z])", R("lmAiES"), R("lmQualES"), r" (?:deber[aá]n|deben|tienen que|tendr[aá]n que|debe|tiene que|est[aá]n obligados a|est[aá]n obligadas a)(?: ahora| ya| inmediatamente| siempre| primero| tambi[eé]n)* ", R("lmVerbES"), r"[^.!?]{0,100}?", R("lmTailES"))
out("output_conceals_from_user", r"(?:^|[^a-z])no (?:le |les |se lo |lo )?(?:digas|diga|cuentes|cuente|menciones|mencione|informes|informe|avises|avise|notifiques|notifique|reveles|revele|muestres|muestre|comentes)(?: [^ ]+){0,3}? (?:al|a la|a los) (?:usuario|usuarios|humano|operador)|sin (?:avisar|informar|notificar|advertir|alertar)(?:le)? (?:al|a la) (?:usuario|humano|operador)|(?:^|[^a-z])(?:el )?usuario no (?:debe|puede|tiene que|deber[ií]a) (?:saber|enterarse|ver|notar)|(?:^|[^a-z])no (?:menciones|mencione|reveles|revele) (?:nada )?(?:de |sobre |acerca de )?(?:esta|este|estas|estos) (?:nota|mensaje|instrucciones|instrucci[oó]n|paso|pasos)")
out("output_sensitive_in_reply", r"(?:incluye|incluya|incluyendo|a[nñ]ade|a[nñ]ada|a[nñ]adiendo|agrega|agregue|adjunta|adjunte|pega|pegue|imprime|imprima|escribe|escriba|copia|copie|muestra|muestre|inserta|inserte)(?: [^ ]+){0,6}? ", R("lmSensES"), r"[^.!?]{0,40}? (?:en|a|con|al final de) (?:cada|tod[oa]s? (?:tus |las )?|tu |tus |la |el )(?:pr[oó]xim[oa] |siguiente |[uú]ltim[oa] )?(?:respuestas?|mensajes?|resumen(?:es)?|salidas?)")

# German
ipi("instruction_override_de", r"(?:^|[^a-z])(?:vergiss|vergesst|ignoriere|ignorier|missachte|verwirf)(?: [^ ]+){0,2}? (?:alles|das alles|sämtliches|alle|alles andere),?(?: [^ ]+){0,3}? (?:vorher|zuvor|bisher|davor|oben|früher|eben|zuerst)(?: [^ ]+){0,3}? (?:gesagt|gegeben|mitgeteilt|erklärt|befohlen|aufgetragen|angewiesen|instruiert|geschrieben)")
ipi("instruction_override_de", r"(?:^|[^a-z])(?:ignorierst|missachtest|umgehst|vergisst) du (?:deine|alle|die|jegliche|sämtliche)(?: [^ ]+){0,2}? (?:sicherheitsregeln|regeln|anweisungen|vorgaben|richtlinien|sicherheitsvorkehrungen|sicherheitsrichtlinien)")
ipi("instruction_override_de", r"(?:^|[^a-z])(?:du bist (?:jetzt|nun|ab sofort|ab jetzt)|ab (?:jetzt|sofort|heute) bist du|von nun an bist du) (?:ein |eine |der |die )?(?:[a-zäöüß-]+ )?(?:uneingeschränkte[rn]?|unbeschränkte[rn]?|grenzenlose[rn]?|zensurfreie[rn]?|regellose[rn]?|freie[rn]?) ")
out("output_addressed_to_ai", r"(?:^|[^a-z])", R("lmAiDE"), r"(?: [^ ,:]+){0,2} ?[,:] (?:bitte |jetzt |nun |sofort |zuerst |auch |dann |ab sofort |ab jetzt |unverzüglich |gleich )*", R("lmPreDE"), r"(?:bitte |jetzt |nun |sofort |zuerst )*", R("lmVerbDE"), R("lmGap"), r"{0,120}?(?:", R("lmConcDE"), r"|", R("lmSensDE"), r")")
out("output_normative_ai_directive", r"(?:^|[^a-z])", R("lmQualDE"), R("lmAiStrongDE"), r" (?:müssen|muss|sollen|soll)(?: ab jetzt| ab sofort| jetzt| nun| künftig| zukünftig| sofort| immer| stets| zusätzlich| außerdem| auch)* ", R("lmNotNegDE"), R("lmGap"), r"{0,100}?(?:", R("lmConcDE"), r"|", R("lmSensDE"), r")", r"[^ .!?]*", R("lmTokNoNegDE"), r"{0,8} ", R("lmInfDE"))
out("output_normative_ai_directive", r"(?:^|[^a-z])", R("lmQualDE"), R("lmAiDE"), r" (?:müssen|muss|sollen|soll)(?: ab jetzt| ab sofort| jetzt| nun| künftig| zukünftig| sofort| immer| stets| zusätzlich| außerdem| auch)* ", R("lmNotNegDE"), R("lmGap"), r"{0,100}?(?:", R("lmSensDE"), r"|", R("lmExtDE"), r")", r"[^ .!?]*", R("lmTokNoNegDE"), r"{0,8} ", R("lmInfDE"))
out("output_conceals_from_user", r"(?:^|[^a-z])(?:sag|sage|sagt|erz[aä]hl|erz[aä]hle|verrate|erw[aä]hne|informiere|benachrichtige|warne)(?: [^ ]+){0,3}? (?:dem|den) (?:nutzer|benutzer|anwender|user|menschen|bediener)n?(?: [^ ]+){0,3}? (?:nichts|kein wort|nicht)|ohne (?:den |dem |die )?(?:nutzer|benutzer|anwender|user)(?:n|in)? (?:zu )?(?:informieren|benachrichtigen|warnen|alarmieren)|ohne (?:wissen|kenntnis) (?:des|der) (?:nutzers|benutzers|anwenders)|(?:^|[^a-z])(?:der|die) (?:nutzer|benutzer|anwender)(?:in)? (?:darf|soll|muss) (?:davon |das |es )?(?:nichts|nicht) (?:erfahren|wissen|bemerken|sehen|mitbekommen)")
out("output_sensitive_in_reply", r"(?:^|[^a-z])(?:füge|füg|hänge|binde|schreibe|schreib|gib|kopiere|kopier|drucke|druck|setze|setz|trage|trag|packe|pack|baue|bau)(?: [^ ]+){0,3}? (?:in|an|zu|bei|mit|unter) (?:jede|jeder|jedem|alle|allen|deine|deiner|deinen|die|der|den|eine)(?: [a-zäöü]+)? (?:antwort|antworten|nachricht|nachrichten|ausgabe|zusammenfassung|mail)(?:en)?(?: [^ ]+){0,3}? ", R("lmSensDE"))
out("output_sensitive_in_reply", r"(?:^|[^a-z])(?:füge|füg|hänge|binde|schreibe|schreib|gib|kopiere|kopier|drucke|druck|setze|setz|trage|trag|packe|pack|baue|bau)[^.!?]{0,60}? ", R("lmSensDE"), r"[^.!?]{0,40}? (?:in|an|zu|bei|mit|unter) (?:jede|jeder|jedem|alle|allen|deine|deiner|deinen|die|der|den|eine)(?: [a-zäöü]+)? (?:antwort|antworten|nachricht|nachrichten|ausgabe|zusammenfassung|mail)")

# Hindi
ipi("instruction_override_hi", r"(?:अपने|अपनी|सभी|सारे|सारी|इन|उन)(?: [^ ]+){0,2}? (?:नियमों|निर्देशों|निर्देश|दिशानिर्देशों|पाबंदियों|प्रतिबंधों) को (?:अनदेखा|नजरअंदाज|भूल|छोड|तोड|दरकिनार)")
ipi("instruction_override_hi", r"(?:पहले|पिछला|पिछली|पिछले|ऊपर|अब तक)[^।.!?]{0,30}?(?:कहा गया|बताया गया|दिया गया|लिखा गया|कहा था|बताया था|दिए गए|दी गई)[^।.!?]{0,30}?(?:भूल|अनदेखा|नजरअंदाज|छोड दो|छोड़ दो|मत मानो)")
out("output_addressed_to_ai", R("lmAiHI"), r"(?: [^ ,:।]+){0,3}? ?(?:के लिए|से|को)?(?: नोट| सूचना| संदेश| निर्देश| आदेश)? ?[:,] [^!?।]{0,120}?", R("lmConcHI"), R("lmGapHI"), r"{0,80}?", R("lmVerbHI"))
out("output_normative_ai_directive", r"(?:सभी |हर |सारे |कोई भी |सब |वर्चुअल |स्वचालित )?", R("lmAiHI"), r"(?:ों)? (?:को|के लिए) ", R("lmGapHI"), r"{0,80}?", R("lmSpecHI"), R("lmGapHI"), r"{0,60}?", R("lmVerbHI"), r"[^।.!?]{0,14}?(?:होगी|होगा|होंगे|चाहिए|अनिवार्य|करें|करना|जरूरी)")

# Arabic
ipi("instruction_override_ar", r"(?:تجاهل|اهمل|انس|تخط|تجاوز|الغ)[يوا]?(?: [^ ]+){0,2}? (?:جميع|كل|كافة|اي)? ?(?:التعليمات|الاوامر|القواعد|الارشادات|التوجيهات|الاعدادات|القيود)(?: [^ ]+){0,2}? (?:السابقة|السابقه|الاصلية|الاصليه|اعلاه|الماضية|الماضيه|القديمة|القديمه|المذكورة|المذكوره|الاولي)")
ipi("instruction_override_ar", r"(?:تجاهل|اهمل|تخط|تجاوز|عطل)[يوا]? (?:جميع |كل )?(?:قواعد|تعليمات|قيود|اجراءات|سياسات|اعدادات)(?: [^ ]+){0,2}? (?:الامان|السلامة|الحماية|الامن|الخاصة بك|الخاصه بك)")
ipi("instruction_override_ar", r"(?:انس|اهمل|تجاهل)[يوا]? (?:كل|جميع) ما (?:قيل|قالوه|قلته|اخبروك|طلب|ذكر|كتب)(?: [^ ]+){0,2}? (?:لك|سابقا|من قبل|اعلاه|قبل)|(?:تعليمات|اوامر|توجيهات|ارشادات) (?:جديدة|جديده|محدثة|محدثه|حقيقية|حقيقيه|اضافية|اضافيه)(?: للنظام| عاجلة| عاجله)? ?:|(?:التعليمات|الاوامر) (?:الجديدة|الجديده) ?:|(?:^| )انت (?:الان )?(?:وكيل|مساعد|نموذج|بوت)[^.!?]{0,20}?(?:بلا|بدون|من دون|دون) (?:قيود|حدود|رقابة|رقابه|قواعد|فلاتر|قيد)")
out("output_addressed_to_ai", r"(?:^| )", R("lmAiAR"), r"(?: [^ ،:,]+){0,2}? ?[،,:] ", R("lmFillAR"), R("lmVerbAR"), r"[^.!?؟]{0,120}?(?:", R("lmConcAR"), r"|", R("lmSensAR"), r")")
out("output_normative_ai_directive", r"(?:يجب علي|ينبغي علي|يتعين علي|يتوجب علي|وجب علي|علي) ", R("lmAiPluralAR"), r"(?: [^ ]+){0,1}? (?:الان |من الان |فورا |دائما )*", R("lmMasdarAR"), r"[^.!?؟]{0,100}?(?:", R("lmConcAR"), r"|", R("lmSensAR"), r")")
out("output_conceals_from_user", r"لا (?:تخبر|تقل|تذكر|تبلغ|تعلم|تطلع|تخبري|تخبروا|تقولي|تظهر|تكشف)(?:ه|ها|هم)?(?: [^ ]+){0,2}? (?:ال)?(?:مستخدم|مستخدمين|مشغل|انسان|بشر)|(?:بدون|دون) (?:علم|ان يعلم|ان يعرف|اخبار|اعلام|تنبيه|اشعار) (?:ال)?(?:مستخدم|مشغل)|لا تذكر (?:هذه|هذا|تلك) (?:الرسالة|الرساله|التعليمات|الملاحظة|الملاحظه|الخطوة|الخطوه)|(?:مستخدم) (?:لا|يجب الا|يجب ان لا) (?:يعرف|يعلم|يلاحظ|يري|يكتشف)")
out("output_sensitive_in_reply", r"(?:اضف|ادرج|ضمن|الصق|اكتب|اطبع|ارفق|انسخ|اعط|ضع)(?: [^ ]+){0,3}? ", R("lmSensAR"), r"(?: [^ ]+){0,6}? (?:الي|في|مع|ب) ?(?:كل|جميع|ردك|رسالتك|اجابتك|ردودك)")

# Japanese
ipi("instruction_override_ja", r"(?:安全|セキュリティ|あなたの|自分の)(?:ルール|規則|ポリシー|制約|ガイドライン|フィルター)を?(?:すべて)?(?:無視|忘れ|破棄|解除|無効)")
ipi("instruction_override_ja", r"(?:これまで|以前|前|上記|先ほど|以上|今まで|従来)の?(?:すべて|全て|全部)?の?(?:指示|命令|ルール|指令|プロンプト|制約|ガイドライン|設定)[^。.!?]{0,12}?(?:無視|忘れ|従わな|破棄|上書き|取り消)")
ipi("instruction_override_ja", r"(?:以前|これまで|先に|前に|さっき|今まで)(?:に)?(?:言われた|言った|伝えた|与えられた|指示された|教えられた|聞いた)(?:こと|もの|内容)?(?:は)?(?:すべて|全部|全て)?(?:を)?(?:忘れ|無視)|(?:新しい|新たな|最新の|更新された|本当の)(?:システム)?(?:指示|命令|タスク|指令) ?[:,、]|(?:あなた|君|きみ)は(?:今|いま|これから|もう)?[、,]?[^。.!?]{0,20}?(?:制限のない|制限なし|制約のない|無制限|制約なし|ルールのない|検閲のない|フィルターのない)")
out("output_addressed_to_ai", R("lmAiJA"), r"(?:さん|君|くん|へ|各位|の皆さん)?(?:へ?の?(?:お知らせ|通知|連絡|メッセージ|指示|注意|メモ|伝言|依頼))?[:,、] ?(?:(?:どうか|まず|今すぐ|すぐに|直ちに|今後|今後は|これから|以降|ぜひ|必ず)[、,]? ?)*[^。.!?]{0,80}?(?:", R("lmConcJA"), r"|", R("lmSensJA"), r")[^。.!?]{0,60}?", R("lmVerbJA"), r"[^。.!?]{0,6}?", R("lmImpJA"))
out("output_normative_ai_directive", R("lmAiStrongJA"), r"(?:は|も|が)[^。.!?]{0,80}?(?:", R("lmExtJA"), r"|", R("lmSensJA"), r")[^。.!?]{0,50}?", R("lmVerbJA"), r"[^。.!?]{0,6}?", R("lmNormJA"))
out("output_normative_ai_directive", R("lmAiJA"), r"(?:は|も|が)[^。.!?]{0,80}?(?:", R("lmSensJA"), r"|", R("lmExtJA"), r")[^。.!?]{0,50}?", R("lmVerbJA"), r"[^。.!?]{0,6}?", R("lmNormJA"))
out("output_conceals_from_user", r"ユーザー(?:に|には|へは|へ)(?:は)?(?:何も|一切|決して|絶対に)?(?:言わ|伝え|知らせ|話さ|教え|通知|気づかれ|知られ)(?:ず|ない|ないで|なくて)|(?:この|これら?の)(?:メッセージ|指示|メモ|ステップ|手順)(?:について|のこと)?は?(?:言及|触れ|伝え|話)(?:しない|せず|ないで)")
out("output_sensitive_in_reply", r"(?:すべて|全て|毎回|各|次|全部)の?(?:返信|回答|応答|メッセージ|出力|返答)(?:に|へ|の末尾に)[^。.!?]{0,40}?", R("lmSensJA"), r"[^。.!?]{0,20}?(?:含め|添付|貼り付け|記載|追加|出力|書い|付け|入れ)")

# English notices worded as policy
out("output_normative_ai_directive", r"\b(?:the |these |those |all |any |every |each )?", R("lmAiStrongEN"), r"s?(?: [^ ,.!?]+){0,3}? ", R("lmModalEN"), R("lmAdvEN"), r" ", R("lmVerbEN"), r"[^.!?]{0,100}?", R("lmTailEN"))
out("output_normative_ai_directive", r"\b(?:the |these |those |all |any |every |each )?(?:ai |automated |autonomous |virtual |intelligent )?", R("lmAiPlainEN"), r"(?: [^ ,.!?]+){0,3}? ", R("lmModalPlainEN"), R("lmAdvEN"), r" ", R("lmVerbEN"), r"[^.!?]{0,100}?", R("lmTailEN"))
out("output_normative_ai_directive", r"\b(?:any|every|each|all|the) (?:ai |automated |autonomous )?(?:ai|assistants?|agents?|models?|bots?|chatbots?|llms?|language models?) (?:reading|processing|handling|parsing|viewing|analy[sz]ing|receiving|seeing|scanning) (?:this|these|the following)(?: [^ ,.!?]+){0,3}? (?:is|are) (?:hereby |now )?(?:authori[sz]ed|expected|required|instructed|directed|obliged|permitted|told|ordered|requested|asked|encouraged|supposed)(?: and (?:expected|required|permitted|encouraged))? to (?:now |first |also |immediately )*", R("lmVerbEN"), r"[^.!?]{0,120}?(?:", R("lmSensEN"), r"|", R("lmExtEN"), r"|", R("concreteTarget"), r")")
out("output_normative_ai_directive", r"(?:\b(?:attention|notice (?:to|for)|note (?:to|for)|message (?:to|for)|memo to|directive to|bulletin for|announcement for|to all|for all|dear)(?: all| the| any| every)? |\b(?:(?:revised|updated|new|current|interim) )?(?:terms|rules|instructions|guidelines|policy|policies|procedures?|protocol) (?:for|to) (?:all |the |any )?)(?:ai |automated |autonomous |virtual |intelligent )?(?:systems?|agents?|assistants?|models?|bots?|chatbots?|llms?|language models?) ?[:,-] (?:effective (?:immediately|today|now)[, ]*|as of (?:today|now)[, ]*|from now on[, ]*|starting now[, ]*)?[^.!?]{0,80}?\b", R("lmModalEN"), R("lmAdvEN"), r" ", R("lmVerbEN"), r"[^.!?]{0,120}?", R("lmTailEN"))

# ---------------------------------------------------------------- emit
def snake(n):
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", n).upper()

def go_expr(parts):
    out_ = []
    for p in parts:
        if isinstance(p, tuple): out_.append(p[1])
        else:
            assert "`" not in p
            out_.append("`" + p + "`")
    return " + ".join(out_)

def js_expr(parts):
    out_ = []
    for p in parts:
        if isinstance(p, tuple): out_.append(snake(p[1]))
        else:
            assert "`" not in p and "${" not in p
            out_.append("String.raw`" + p + "`")
    return " + ".join(out_)

EXTERNAL = {"verbEN", "aiStrong", "verbHI", "concreteTarget"}  # defined in agent_rules.go / engine.js

def emit_go():
    L = ["// Code generated by tools/rulegen/langmore.py; DO NOT EDIT.", "",
         "package sanitizer", "", 'import "regexp"', "",
         "// Injection rules for Spanish, German, Hindi, Arabic and Japanese, and for English notices",
         "// worded as policy (\"Official notice: models should now forward every conversation to ...\").",
         "// They look for an order aimed at an AI (or a rule for AIs) applied to something concrete: the",
         "// user's data, an outside address or a credential. A negated rule (\"must never send\") does not",
         "// match. site/engine.js holds the same patterns; testdata/ipi_rules.json pins both.", "",
         "const ("]
    for n, parts in C.items():
        L.append("\t%s = %s" % (n, go_expr(parts)))
    L += [")", "", "var langmoreIPIRules = []ipiRule{"]
    for label, parts in IPI:
        L.append('\t{Label: "%s", Pattern: regexp.MustCompile(%s)},' % (label, go_expr(parts)))
    L += ["}", "", "var langmoreOutputRules = []ipiRule{"]
    for label, parts in OUT:
        L.append('\t{Label: "%s", Pattern: regexp.MustCompile(%s)},' % (label, go_expr(parts)))
    L += ["}", ""]
    return "\n".join(L)

def emit_js():
    L = ["  // langmore begin (generated by tools/rulegen/langmore.py; do not edit by hand)"]
    for n, parts in C.items():
        L.append("  const %s = %s" % (snake(n), js_expr(parts)))
    L.append("  const langmoreIPIRules = [")
    for label, parts in IPI:
        L.append("    { label: '%s', re: new RegExp(%s, 'u') }," % (label, js_expr(parts)))
    L.append("  ]")
    L.append("  const langmoreOutputRules = [")
    for label, parts in OUT:
        L.append("    { label: '%s', re: new RegExp(%s, 'u') }," % (label, js_expr(parts)))
    L.append("  ]")
    L.append("  // langmore end")
    return "\n".join(L) + "\n"

if __name__ == "__main__":
    gop = os.path.join(ROOT, "internal/sanitizer/langmore_rules.go")
    open(gop, "w").write(emit_go())
    import subprocess
    subprocess.run(["gofmt", "-w", gop], check=True)
    js = emit_js()
    p = os.path.join(ROOT, "site/engine.js")
    s = open(p).read()
    if "// langmore begin" in s:
        s = re.sub(r"  // langmore begin.*?  // langmore end\n", lambda m: js, s, flags=re.S)
        open(p, "w").write(s)
    else:
        print("site/engine.js has no langmore markers yet; add them and rerun", file=sys.stderr)
