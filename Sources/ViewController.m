#import "ViewController.h"
#import "ProbeRunner.h"
#import "ProbeLog.h"

@interface ViewController ()
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UITextView *logView;
@end

@implementation ViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"KRWProbe";
    self.view.backgroundColor = [UIColor systemBackgroundColor];

    UILabel *note = [[UILabel alloc] init];
    note.text = @"iPhone 14 Pro / 27.0.1 research harness. Risky probes can panic. "
                 "After a reboot, reopen the app and tap Resume.";
    note.font = [UIFont systemFontOfSize:12];
    note.textColor = [UIColor secondaryLabelColor];
    note.numberOfLines = 0;

    self.statusLabel = [[UILabel alloc] init];
    self.statusLabel.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    self.statusLabel.numberOfLines = 0;
    self.statusLabel.textColor = [UIColor labelColor];

    self.logView = [[UITextView alloc] init];
    self.logView.editable = NO;
    self.logView.selectable = YES;
    self.logView.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightRegular];
    self.logView.backgroundColor = [UIColor secondarySystemBackgroundColor];
    self.logView.textContainerInset = UIEdgeInsetsMake(6, 6, 6, 6);
    self.logView.layer.cornerRadius = 8;
    self.logView.clipsToBounds = YES;

    UIStackView *buttons = [[UIStackView alloc] initWithArrangedSubviews:@[
        [self button:@"Run safe diagnostics" action:@selector(runSafe)],
        [self button:@"Run risky queue (may panic)" action:@selector(runRisky)],
        [self button:@"Resume risky queue" action:@selector(runRisky)],
        [self button:@"Run ANE HWX probe (may panic)" action:@selector(runANE)],
        [self button:@"Skip next risky probe" action:@selector(skipRisky)],
        [self button:@"Skip next ANE probe" action:@selector(skipANE)],
        [self button:@"Reset queue state" action:@selector(resetState)],
        [self button:@"Share probe.log" action:@selector(shareLog)],
        [self button:@"Share all logs (zip)" action:@selector(shareAllLogs)],
    ]];
    buttons.axis = UILayoutConstraintAxisVertical;
    buttons.spacing = 8;

    // The button list is taller than the screen on iPhone 14 Pro.  Put it in
    // its own scroll view so buttons never overlap or become untappable.
    UIScrollView *buttonScroll = [[UIScrollView alloc] init];
    buttonScroll.translatesAutoresizingMaskIntoConstraints = NO;
    buttonScroll.showsVerticalScrollIndicator = YES;
    buttonScroll.alwaysBounceVertical = YES;
    [buttonScroll addSubview:buttons];
    buttons.translatesAutoresizingMaskIntoConstraints = NO;
    [NSLayoutConstraint activateConstraints:@[
        [buttons.leadingAnchor constraintEqualToAnchor:buttonScroll.contentLayoutGuide.leadingAnchor],
        [buttons.trailingAnchor constraintEqualToAnchor:buttonScroll.contentLayoutGuide.trailingAnchor],
        [buttons.topAnchor constraintEqualToAnchor:buttonScroll.contentLayoutGuide.topAnchor],
        [buttons.bottomAnchor constraintEqualToAnchor:buttonScroll.contentLayoutGuide.bottomAnchor],
        [buttons.widthAnchor constraintEqualToAnchor:buttonScroll.frameLayoutGuide.widthAnchor],
    ]];

    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[
        note, self.statusLabel, buttonScroll, self.logView
    ]];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 12;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:stack];

    UILayoutGuide *guide = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [stack.leadingAnchor constraintEqualToAnchor:guide.leadingAnchor constant:16],
        [stack.trailingAnchor constraintEqualToAnchor:guide.trailingAnchor constant:-16],
        [stack.topAnchor constraintEqualToAnchor:guide.topAnchor constant:12],
        [stack.bottomAnchor constraintEqualToAnchor:guide.bottomAnchor constant:-12],
        [buttonScroll.heightAnchor constraintEqualToConstant:260],
        [self.logView.heightAnchor constraintGreaterThanOrEqualToConstant:220],
    ]];

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(logUpdated:)
                                                 name:ProbeLogDidUpdateNotification
                                               object:nil];
    [self refresh];
}

- (UIButton *)button:(NSString *)title action:(SEL)action {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    [b setTitle:title forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont systemFontOfSize:15 weight:UIFontWeightMedium];
    b.contentHorizontalAlignment = UIControlContentHorizontalAlignmentLeft;
    b.backgroundColor = [UIColor tertiarySystemFillColor];
    b.layer.cornerRadius = 8;
    b.contentEdgeInsets = UIEdgeInsetsMake(10, 12, 10, 12);
    [b addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    return b;
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
}

- (void)viewDidAppear:(BOOL)animated {
    [super viewDidAppear:animated];
    [self refresh];
}

- (void)logUpdated:(NSNotification *)note {
    [self refresh];
}

- (void)refresh {
    self.statusLabel.text = [[ProbeRunner shared] status];
    self.logView.text = [[ProbeLog shared] tail:300];
    if (self.logView.text.length > 0) {
        [self.logView scrollRangeToVisible:NSMakeRange(self.logView.text.length - 1, 1)];
    }
}

- (void)runSafe {
    [[ProbeRunner shared] runSafeQueue];
    [self refresh];
}

- (void)runRisky {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Run risky queue?"
        message:@"These probes may panic or hang the device (AVE params, IGMP UAF, IOSurface UAF, Scaler tile, spec revoke). "
                 "Progress is saved; after reboot reopen the app and resume."
        preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"Run" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *a) {
        [[ProbeRunner shared] runRiskyQueue];
        [self refresh];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)runANE {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Run ANE HWX probe?"
        message:@"Loads a precompiled BEEFFACE ANE model through _ANEModel/_ANEClient. "
                 "The patched variants target the iOS 27.0.1 AppleH11ANEInterface getMachoSectionInfo bug "
                 "and may panic. Progress is saved; reopen the app to resume."
        preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"Run" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *a) {
        [[ProbeRunner shared] runANEQueue];
        [self refresh];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)skipRisky {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Skip next risky probe?"
        message:@"Use this after a reboot when a probe keeps repeating or hangs. It only advances the saved index; "
                 "it does not stop a probe that is already running. Force-quit first if the queue is active."
        preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"Skip" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *a) {
        [[ProbeRunner shared] skipRisky];
        [self refresh];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)skipANE {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Skip next ANE probe?"
        message:@"Advances the saved ANE queue index. Use after a panic/hang if the same ANE probe repeats."
        preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"Skip" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *a) {
        [[ProbeRunner shared] skipANE];
        [self refresh];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)resetState {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Reset queue state?"
        message:@"This clears the safe/risky/ANE resume indexes. Logs are kept."
        preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"Reset" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *a) {
        [[ProbeRunner shared] reset];
        [self refresh];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)shareLog {
    NSURL *url = [NSURL fileURLWithPath:[[ProbeLog shared] logPath]];
    UIActivityViewController *vc = [[UIActivityViewController alloc] initWithActivityItems:@[ url ] applicationActivities:nil];
    vc.popoverPresentationController.sourceView = self.view;
    vc.popoverPresentationController.sourceRect = self.view.bounds;
    [self presentViewController:vc animated:YES completion:nil];
}

- (void)shareAllLogs {
    UIDevice *dev = [UIDevice currentDevice];
    NSString *info = [NSString stringWithFormat:
        @"device=%@ system=%@ %@\nprocess=%@\nstatus=%@\n",
        dev.model, dev.systemName, dev.systemVersion,
        NSProcessInfo.processInfo.processName,
        [[ProbeRunner shared] status]];
    NSString *zip = [[ProbeLog shared] exportZipWithInfo:info];
    if (!zip) {
        UIAlertController *a = [UIAlertController alertControllerWithTitle:@"Export failed"
            message:@"Could not create the log zip."
            preferredStyle:UIAlertControllerStyleAlert];
        [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
        [self presentViewController:a animated:YES completion:nil];
        return;
    }
    NSURL *url = [NSURL fileURLWithPath:zip];
    UIActivityViewController *vc = [[UIActivityViewController alloc] initWithActivityItems:@[ url ] applicationActivities:nil];
    vc.popoverPresentationController.sourceView = self.view;
    vc.popoverPresentationController.sourceRect = self.view.bounds;
    [self presentViewController:vc animated:YES completion:nil];
}

@end
