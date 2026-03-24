using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using System.Diagnostics;
using TestMVC.Models;

namespace TestMVC.Controllers
{
    public class HomeController : Controller
    {

        private readonly IConfiguration _config;
        private readonly ILogger<HomeController> _logger;

        public HomeController(IConfiguration config, ILogger<HomeController> logger)
        {
            _config = config;
            _logger = logger;
        }

        [Authorize(Roles = "billing")]
        public IActionResult Index()
        {
            var u = this.HttpContext.User.IsInRole("billing");
            return View();
        }

        [Authorize(Roles = "NAN")]
        public IActionResult ForbiddenResource()
        {
            return View(); 
        }

        public IActionResult Privacy()
        {
            return View();
        }

        [ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
        public IActionResult Error()
        {
            return View(new ErrorViewModel { RequestId = Activity.Current?.Id ?? HttpContext.TraceIdentifier });
        }

        [HttpGet]
        public async Task<IActionResult> Login(CancellationToken ct, string? returUrl = null)
        {
            return View(new LoginModel { RedirectUrl = returUrl });
        }

        [HttpPost]
        public async Task<IActionResult> Login(LoginModel login, CancellationToken ct)
        {
            if (string.IsNullOrWhiteSpace(login.UserName) || string.IsNullOrWhiteSpace(login.Password)) return Unauthorized();
            var jwtSection = _config.GetSection("Jwt");

            var tokenData = new TokenData
            {
                UserName = login.UserName,
                Issuer = jwtSection["Issuer"],
                Audience = jwtSection["Audience"],
                SigningKey = jwtSection["SigningKey"],
                Roles = ["products", "billing"]
            };             

            string token = Utilities.GenerateToken(tokenData);

            Response.Cookies.Append("access_token", token, new CookieOptions
            {
                HttpOnly = true,
                Secure = true,
                SameSite = SameSiteMode.Strict,
                Expires = DateTimeOffset.UtcNow.AddHours(1),        
            });

            _logger.LogInformation($"{login.UserName} logged in at {DateTime.Now}. Token generated.");

            IActionResult result = string.IsNullOrWhiteSpace(login.RedirectUrl) ? RedirectToAction("Index") : LocalRedirect(login.RedirectUrl);
            return result;
        }
    }
}
