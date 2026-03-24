using System.ComponentModel.DataAnnotations;

namespace TestMVC.Models
{
    public class LoginModel
    {
        [Required]
        public  string? UserName { get; set; }

        [Required]
        public  string? Password { get; set; }

        public string? RedirectUrl { get; set; }
    }
}
