using Microsoft.AspNetCore.Http;

namespace Business.Middlewares
{
    // Güvenlik Başlıkları için Ara Katman (A02:2025): Security Misconfigurations önlemleri kapsamında güvenlik başlıklarını eklemek için bir ara katman.
    // HSTS (HTTP Strict Transport Security): Tarayıcılara yalnızca HTTPS üzerinden bağlanmalarını söyler.
    // XSS (Cross-Site Scripting) Koruması: Tarayıcılara XSS saldırılarını engellemelerini söyler.
    public class SecurityHeadersMiddleware
    {
        private readonly RequestDelegate _next;

        public SecurityHeadersMiddleware(RequestDelegate next)
        {
            _next = next;
        }

        public async Task InvokeAsync(HttpContext context)
        {
            // A02:2025 - Security Misconfigurations önlemleri

            // Tarayıcının MIME (Multipurpose Internet Mail Extensions) türünü algılamasını engeller. Yani dosyalar hakkında yanlış yorum yapmasını önler.
            // Olasılıklar: nosniff, sniff
            context.Response.Headers.Append("X-Content-Type-Options", "nosniff");

            // Clickjacking saldırılarına karşı koruma sağlar. Sitenizin Iframe (pencere) içinde yüklenmesini engeller.
            // Olasılıklar: DENY, SAMEORIGIN, ALLOW-FROM uri
            context.Response.Headers.Append("X-Frame-Options", "DENY");

            // XSS korumasını etkinleştirir. Tarayıcılara XSS saldırılarını engellemelerini söyler. Eski tarayıcılar içindir.
            // Olasılıklar: 0, 1; mode=block
            context.Response.Headers.Append("X-XSS-Protection", "1; mode=block");

            // Refferer bilgisinin gönderilmesini kontrol eder. Gizlilik için önemlidir.
            // Olasılıklar: no-referrer, no-referrer-when-downgrade, same-origin, origin, strict-origin-when-cross-origin
            context.Response.Headers.Append("Referrer-Policy", "no-referrer");

            // A05:2025 - Injection (XSS dahil) önlemleri, CSP (Content Security Policy) ile içerik kaynaklarını kısıtlar.

            // Not: Proje gereksinimlerine göre CSP politikası özelleştirilmelidir.
            // Örnek dışarıya tamamen kapalı bir politika: CDN veya benzeri kaynaklar kullanılmıyorsa. Statik dosyalar 'self' olarak kabul edilir.
            context.Response.Headers.Append("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; font-src 'self'; frame-src 'self';");

            // Örnek global CDN kullanımına izin veren politika: Bootstrap ve/veya Fontawesome gibi.
            //context.Response.Headers.Append("Content-Security-Policy", "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; style-src 'self' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; img-src 'self'; connect-src 'self'; font-src 'self' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; frame-src 'self';");

            // Örnek: En güvensiz her şeye açık politika (geliştirme ortamı için önerilir, üretim ortamında kullanılmamalıdır):
            //context.Response.Headers.Append("Content-Security-Policy", "default-src * 'unsafe-inline' 'unsafe-eval' data: blob:;");


            await _next(context);
        }
    }
}
