import java.sql.*;

public class UserDao {
    private static final String DB_PASSWORD = "Oracle#Prod#2026";

    public ResultSet findUser(Connection conn, String userId) throws SQLException {
        Statement stmt = conn.createStatement();
        // 취약: 문자열 연결 SQL (CWE-89)
        return stmt.executeQuery("SELECT * FROM users WHERE id = '" + userId + "'");
    }

    public ResultSet findUserSafe(Connection conn, String userId) throws SQLException {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");
        ps.setString(1, userId);
        return ps.executeQuery();
    }
}
