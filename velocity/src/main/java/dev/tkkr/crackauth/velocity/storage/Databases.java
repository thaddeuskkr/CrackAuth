package dev.tkkr.crackauth.velocity.storage;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import dev.tkkr.crackauth.velocity.config.Settings;

/** Opens the MariaDB connection pool CrackAuth stores accounts in. */
public final class Databases {
    private Databases() {
    }

    public static AccountStore open(Settings.Database settings) {
        HikariConfig config = new HikariConfig();
        // Naming the class through a reference keeps it correct after the driver is relocated in the shaded jar.
        config.setDriverClassName(org.mariadb.jdbc.Driver.class.getName());
        config.setJdbcUrl(settings.url());
        config.setUsername(settings.username());
        config.setPassword(settings.password());
        config.setMaximumPoolSize(settings.poolSize());
        config.setMinimumIdle(1);
        config.setPoolName("CrackAuth");
        config.setConnectionTimeout(10_000);
        config.setInitializationFailTimeout(-1);
        HikariDataSource source = new HikariDataSource(config);
        return new SqlAccountStore(source, source, settings.tablePrefix());
    }
}
