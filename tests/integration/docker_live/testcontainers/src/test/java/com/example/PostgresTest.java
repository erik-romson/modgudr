package com.example;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import org.junit.jupiter.api.Test;
import org.testcontainers.postgresql.PostgreSQLContainer;

class PostgresTest {

    @Test
    void selectsOne() throws SQLException {
        try (PostgreSQLContainer postgres = new PostgreSQLContainer("postgres:17-alpine").withExposedPorts(5432)) {
            postgres.start();
            try (Connection connection = postgres.createConnection("");
                 Statement statement = connection.createStatement();
                 ResultSet rows = statement.executeQuery("select 1")) {
                assertTrue(rows.next());
                assertEquals(1, rows.getInt(1));
            }
        }
    }
}
