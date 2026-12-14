package example;

import java.net.URI;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.autoscaling.AutoScalingClient;
import software.amazon.awssdk.services.autoscaling.model.SetDesiredCapacityRequest;
import software.amazon.awssdk.services.route53.Route53Client;
import software.amazon.awssdk.services.route53.model.ChangeResourceRecordSetsRequest;
import software.amazon.awssdk.services.s3.*;
import software.amazon.awssdk.services.sts.StsClient;

// ssc:recovery
public class Failover {
    private final Route53Client dns = Route53Client.builder().region(Region.US_EAST_1).build();
    private final StsClient sts;
    private final AutoScalingClient scaling;

    Failover(AutoScalingClient scaling) {
        this.sts = StsClient.builder().endpointOverride(URI.create("https://sts.amazonaws.com")).build();
        this.scaling = scaling;
    }

    static S3Client storage() {
        return S3Client.create();
    }

    void run(String name) {
        dns.changeResourceRecordSets(ChangeResourceRecordSetsRequest.builder().hostedZoneId("Z1").build());
        this.sts.getCallerIdentity();
        scaling.setDesiredCapacity(SetDesiredCapacityRequest.builder().autoScalingGroupName("standby").desiredCapacity(4).build());
        dns.listHostedZonesPaginator().stream().count();
        storage().createBucket(b -> b.bucket("payments-failover"));
        String unrelated = name.toUpperCase();
    }
}
