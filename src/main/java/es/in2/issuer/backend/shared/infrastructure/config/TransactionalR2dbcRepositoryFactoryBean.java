package es.in2.issuer.backend.shared.infrastructure.config;

import org.aopalliance.intercept.MethodInterceptor;
import org.springframework.beans.BeansException;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.data.r2dbc.repository.support.R2dbcRepositoryFactoryBean;
import org.springframework.data.repository.Repository;
import org.springframework.transaction.ReactiveTransactionManager;
import org.springframework.transaction.annotation.AnnotationTransactionAttributeSource;
import org.springframework.transaction.annotation.SpringTransactionAnnotationParser;
import org.springframework.transaction.interceptor.TransactionAttribute;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.io.Serializable;

/**
 * Makes the {@code @Transactional} of the R2DBC repositories effective (EUD-383, D-21).
 *
 * <p>Spring Data marks repository proxies so the global transaction advisor skips them, and Spring Data R2DBC adds
 * no transaction interceptor of its own: without this factory neither the repository annotations nor the
 * {@code readOnly} transactions of {@code SimpleR2dbcRepository} open a transaction. The platform SDK only sets the
 * tenant role and schema when a transaction begins, so a repository call outside one would not see the tenant tables.
 *
 * <p>The repository interface decides, as in the Spring Data modules that do add the interceptor: the annotation of
 * the method, else the one of the interface, which also governs the inherited CRUD methods. The {@code readOnly}
 * annotation of {@code SimpleR2dbcRepository} is ignored; a repository without annotation runs without transaction.
 *
 * <p>The returned publisher is wrapped with a {@link TransactionalOperator} instead of adding Spring's
 * {@code TransactionInterceptor}: that one proceeds the invocation on each subscription, so a second subscription
 * (a {@code @Scheduled} publisher, a {@code retry}) finds no query interceptor left for a derived query.
 */
public class TransactionalR2dbcRepositoryFactoryBean<T extends Repository<S, I>, S, I extends Serializable>
        extends R2dbcRepositoryFactoryBean<T, S, I> {

    public TransactionalR2dbcRepositoryFactoryBean(Class<? extends T> repositoryInterface) {
        super(repositoryInterface);
    }

    @Override
    public void setBeanFactory(BeanFactory beanFactory) throws BeansException {
        super.setBeanFactory(beanFactory);
        addRepositoryFactoryCustomizer(factory -> factory.addRepositoryProxyPostProcessor(
                (proxyFactory, repositoryInformation) -> proxyFactory.addAdvice(
                        transactionsOf(repositoryInformation.getRepositoryInterface(), beanFactory))));
    }

    private static MethodInterceptor transactionsOf(Class<?> repositoryInterface, BeanFactory beanFactory) {
        AnnotationTransactionAttributeSource annotations = new AnnotationTransactionAttributeSource();
        TransactionAttribute ofInterface =
                new SpringTransactionAnnotationParser().parseTransactionAnnotation(repositoryInterface);
        return invocation -> {
            Object result = invocation.proceed();
            TransactionAttribute ofMethod =
                    annotations.getTransactionAttribute(invocation.getMethod(), repositoryInterface);
            TransactionAttribute attribute = ofMethod != null ? ofMethod : ofInterface;
            if (attribute == null) {
                return result;
            }
            TransactionalOperator operator = TransactionalOperator.create(
                    beanFactory.getBean(ReactiveTransactionManager.class), attribute);
            if (result instanceof Mono<?> mono) {
                return operator.transactional(mono);
            }
            return result instanceof Flux<?> flux ? operator.transactional(flux) : result;
        };
    }
}
