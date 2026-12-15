package es.in2.issuer.backend.shared.infrastructure.config;

import es.in2.issuer.backend.IssuerApiApplication;
import io.r2dbc.spi.ConnectionFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.r2dbc.repository.config.EnableR2dbcRepositories;
import org.springframework.r2dbc.connection.R2dbcTransactionManager;
import org.springframework.transaction.ReactiveTransactionManager;
import org.springframework.transaction.reactive.TransactionalOperator;

/**
 * Enables reactive transactions for R2DBC. Prior to EUD-72 the Issuer performed
 * no multi-statement atomic writes, so no reactive transaction manager was wired.
 *
 * <p>{@code updateCatalog()} needs an atomic {@code deleteAll + insert} replace:
 * without a transaction, a failure after {@code deleteAll} would leave the tenant
 * with zero rows, which the read side interprets as "nothing enabled" — the tenant
 * would stop issuing altogether and advertise an empty
 * {@code credential_configurations_supported}, from a write that was never applied.
 * The transaction guarantees rollback to the previous state.
 *
 * <p>The platform SDK sets {@code SET LOCAL ROLE} and {@code search_path} of the tenant when the
 * transaction begins, so every statement in it runs under the tenant role and schema; the SDK
 * declares no transaction manager, so this configuration stays (EUD-383).
 *
 * <p>Services open multi-statement transactions with the programmatic {@link TransactionalOperator}. The R2DBC
 * adapters and repositories are {@code @Transactional} (Spring Boot enables the annotations once this transaction
 * manager exists; the repositories through {@link TransactionalR2dbcRepositoryFactoryBean}), so every business
 * statement runs in a transaction and under the tenant role; inside a service's transaction they join it.
 */
@Configuration
@EnableR2dbcRepositories(basePackageClasses = IssuerApiApplication.class,
        repositoryFactoryBeanClass = TransactionalR2dbcRepositoryFactoryBean.class)
public class R2dbcTransactionConfiguration {

    @Bean
    public ReactiveTransactionManager transactionManager(ConnectionFactory connectionFactory) {
        return new R2dbcTransactionManager(connectionFactory);
    }

    @Bean
    public TransactionalOperator transactionalOperator(ReactiveTransactionManager transactionManager) {
        return TransactionalOperator.create(transactionManager);
    }
}
