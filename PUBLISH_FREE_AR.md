# نشر نيمو AI مجانًا على الإنترنت

كل الخطوات دي **مجانية** (GitHub Pages وGitHub Releases)، ومش محتاجة فلوس ولا بطاقة بنكية. النتيجة: موقع رسمي له عنوان ثابت، وملف ويندوز تقدر أي حد يحمّله، وQR code يفتح صفحة التحميل من الموبايل.

> **مهم:** الموقع بيشرح نيمو AI ويوزّع الملفات، لكنه **لا يشغّل** التطبيق. التطبيق بيشتغل على جهاز المستخدم داخل شبكته المحلية، وهذا مكتوب بوضوح في الموقع.

## 1. حساب GitHub
أنشئ حسابًا مجانيًا على github.com/signup.

## 2. مستودع عام
من GitHub اختار **New repository** واسمه `nemo-ai`، واجعله **Public**.

## 3. ارفع الكود
من مجلد المشروع على جهازك (لو git غير متثبت، نزّله من git-scm.com):

```
git init -b main
git add .
git commit -m "Nemo AI 3.1.2"
git remote add origin https://github.com/USERNAME/nemo-ai.git
git push -u origin main
```

ملف `.gitignore` بيستبعد ملف الأسرار `.env` والبيانات والـ logs، فمفاتيحك وبيانات الأجهزة مش هتتنشر. تأكد دائمًا من `git status` قبل الـ push.

## 4. فعّل الموقع
من المستودع: **Settings ← Pages ← Build and deployment ← Source: GitHub Actions**. بعدها يشتغل workflow اسمه **Website** ويرفع الموقع على:

`https://USERNAME.github.io/nemo-ai/`

## 5. أول إصدار للويندوز
```
git tag v3.1.2
git push origin v3.1.2
```
يشتغل workflow اسمه **Release**، ويعمل ملف `Nemo-AI-Windows.zip` وينشره كإصدار. زر **Download for Windows** في الموقع بيشاور على آخر إصدار تلقائيًا، فمش محتاج تعدّل الموقع كل مرة.

## 6. الـ QR code
صفحة التحميل (`download.html`) فيها QR code جاهز يفتح الصفحة. اطبعه أو صوّره وضعه في أي مكان.

## 7. تظهر في Google وBing
- سجّل الموقع في **Google Search Console** (search.google.com/search-console) وفي **Bing Webmaster Tools** (bing.com/webmasters).
- ارفع خريطة الموقع: `https://USERNAME.github.io/nemo-ai/sitemap.xml`.
- اطلب فهرسة الصفحة الرئيسية من نفس الأداتين.

الظهور في نتائج البحث **ليس مضمونًا**، وعادةً يأخذ أيامًا إلى أسابيع. الصفحة مبنية بشكل يساعد البحث (عنوان ووصف وOpenGraph وJSON-LD وsitemap وrobots)، لكن الترتيب يعتمد على جوجل وبينج.

## 8. عنوان مخصص (اختياري، بتكلفة)
لو اشتريت دومين، ضعه في **Settings ← Pages ← Custom domain**، وأضف `--site-url https://your-domain/` إلى سطر البناء في `.github/workflows/pages.yml`.

## الذكاء الاصطناعي العالمي (الطبقة الثالثة، اختياري لكنه مهم)

نيمو AI يعمل بثلاث طبقات بالترتيب: **قواعد محلية** (دائمًا، بدون إنترنت)، ثم **نموذج محلي** (Ollama على جهازك)، ثم **نموذج عالمي** عبر API سحابي متوافق مع OpenAI.

- احصل على مفتاح مجاني من مزوّد يدعم OpenAI-compatible (مثل Groq أو Google AI Studio أو OpenRouter)، واقرأ شروطه.
- ضع البيانات في ملف `.env` على جهازك **فقط** (لا ترفعه أبدًا):

```
NEMO_GLOBAL_AI_URL=https://api.example-provider.com/v1
NEMO_GLOBAL_AI_KEY=ضع_مفتاحك_هنا
NEMO_GLOBAL_AI_MODEL=اسم_النموذج
```

ما الذي يخرج من جهازك؟ **نص منقّح فقط**: العناوين، وعناوين MAC، وأسماء الأجهزة، والبريد، والكلمات السرية تُستبدل قبل الإرسال. ولا يخرج جرد الشبكة أبدًا، ولا يقدر النموذج العالمي على تنفيذ أي أمر أو تغيير أي جهاز. الرابط لازم يكون `https://` (التشفير مطلوب لحماية المفتاح).

## ملاحظة عن macOS
تطبيق Mac أصلي مؤجل: التوزيع المجاني على macOS يحتاج توقيع التطبيق وتوثيقه (notarization) عند Apple، وهذا يتطلب عضوية Apple Developer مدفوعة. حتى ذلك الوقت، يعمل نيمو AI على macOS من المتصفح (Safari أو Chrome) بعد تشغيله من الكود المصدري بـ Python.
