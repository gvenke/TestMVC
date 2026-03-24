using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace TestMVC
{
    public class TokenData
    {
        public required string UserName;
        public required string Issuer;
        public required string Audience;
        public required string SigningKey;
        public required IEnumerable<string> Roles;
    }

    public class Utilities
    {

        public static string GenerateToken(TokenData data)
        {
            var key = new SymmetricSecurityKey( Encoding.UTF8.GetBytes(data.SigningKey));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
            var claims = new List<Claim>() { new Claim("userName", data.UserName) };

            foreach(string s in data.Roles)
            {
                claims.Add(new Claim("roles", s));
            }

            var token = new JwtSecurityToken(
                issuer: "AdvancedMvcApp",
                audience: "AdvancedMvcApp.Api",
                claims: claims,
                expires: DateTime.UtcNow.AddHours(1),
                signingCredentials: creds);

            return new JwtSecurityTokenHandler().WriteToken(token);
        }
    }
}
